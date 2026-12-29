package eu.jsentinel.jcustos.demo.skill.rest;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC117 (SB27, CWE-348): every skill text and template that recommends
 * {@code ClientAddressResolver.trustedProxies(...)} names the precondition of the reverse-proxy
 * guide - each trusted proxy appends the address it saw to {@code X-Forwarded-For} or replaces
 * the header - and points to {@code docs/security/deployment/reverse-proxy.md}. A proxy that
 * passes the client's header on unchanged lets the client choose its address; someone who
 * follows a skill does not read the guide unless the skill sends them there.
 */
@DisplayName("SC117 — skills that recommend trustedProxies(...) name the SB27 precondition")
class SkillTrustedProxyPreconditionTest {

  private static final String GUIDE = "reverse-proxy.md";

  @Test
  @DisplayName("every SKILL.md and template that recommends trustedProxies(...) names the precondition")
  void everyRecommendationNamesThePrecondition() throws IOException {
    Path skills = SkillSources.skillsDirectory();
    List<String> missing = new ArrayList<>();
    Set<String> recommendingSkills = new TreeSet<>();
    try (Stream<Path> files = Files.walk(skills)) {
      for (Path file : files.filter(SkillTrustedProxyPreconditionTest::isSkillText).toList()) {
        String text = Files.readString(file);
        if (!text.contains("trustedProxies(") && !text.contains("TRUSTED_PROXIES_PROPERTY")) {
          continue;
        }
        recommendingSkills.add(skills.relativize(file).getName(0).toString());
        String name = skills.relativize(file).toString();
        if (!text.contains(GUIDE)) {
          missing.add(name + ": no reference to " + GUIDE);
        }
        if (!(text.contains("X-Forwarded-For") && text.contains("append")
            && text.contains("replace"))) {
          missing.add(name + ": the append-or-replace precondition is not stated");
        }
      }
    }

    assertEquals(List.of(), missing);
    assertTrue(recommendingSkills.containsAll(
            Set.of("jcustos-rest", "jcustos-rest-persistence", "jcustos-vaadin-rest-client")),
        "the check must not run empty after a rename: " + recommendingSkills);
  }

  private static boolean isSkillText(Path file) {
    String name = file.getFileName().toString();
    return Files.isRegularFile(file) && (name.equals("SKILL.md") || name.endsWith(".tmpl"));
  }
}
