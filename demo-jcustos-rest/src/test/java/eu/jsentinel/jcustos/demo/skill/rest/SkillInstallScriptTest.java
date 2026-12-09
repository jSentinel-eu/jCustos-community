package eu.jsentinel.jcustos.demo.skill.rest;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB35 (CWE-1104): {@code scripts/install-skills.sh} installs the skills of the checkout with a
 * stamp and recognises every installed copy that differs from the checkout. The script runs as a
 * real process against a temporary skill directory ({@code CLAUDE_SKILLS_DIR}; {@code HOME} points
 * into the temporary directory as well, so the real {@code ~/.claude/skills} is never touched).
 */
@Timeout(value = 5, unit = TimeUnit.MINUTES)
@DisplayName("SB35 — scripts/install-skills.sh installs the skills and recognises drift")
class SkillInstallScriptTest {

  /** Commit of 00.81.10 (31.08.2026): the state of the skill copies found installed in December. */
  private static final String STALE_COMMIT = "50af6fb9";
  private static final String STAMP = ".jcustos-skill-stamp";

  @TempDir
  Path temp;

  private Path repository;
  private Path skills;

  private record Run(int exitCode, String output) {
  }

  @BeforeEach
  void prepare() {
    repository = SkillSources.repositoryRoot();
    Assumptions.assumeFalse(System.getProperty("os.name", "").toLowerCase().startsWith("windows"),
        "the installer is a bash script");
    Assumptions.assumeTrue(succeeds("bash", "-c", "true"), "bash is not available");
    skills = temp.resolve("skills");
  }

  @Test
  @DisplayName("a copy of the 00.81.10 skills is reported file by file, then replaced completely")
  void staleCopyIsReportedThenReplaced() throws IOException {
    Assumptions.assumeTrue(succeeds("git", "-C", repository.toString(), "cat-file", "-e",
        STALE_COMMIT + "^{commit}"), "commit " + STALE_COMMIT + " is not in this clone");
    Path archive = temp.resolve("stale.tar");
    Path extracted = temp.resolve("stale");
    Files.createDirectories(extracted);
    assertTrue(succeeds("git", "-C", repository.toString(), "archive", "--format=tar", "-o",
        archive.toString(), STALE_COMMIT, "docs/skills/claude"));
    assertTrue(succeeds("tar", "-xf", archive.toString(), "-C", extracted.toString()));
    Files.move(extracted.resolve(SkillSources.SKILLS), skills);
    List<String> staleOnly = filesMissingFromTheCheckout(skills);
    assertFalse(staleOnly.isEmpty(), "00.81.10 shipped templates the checkout no longer has");
    assertTrue(SkillTemplateParityTest.differingTemplates(skills.resolve("jcustos-rest/references"))
        .contains("TokenStore.java.tmpl"), "the stale token store is not the tested one");

    Run check = script("--check");
    assertEquals(1, check.exitCode(), check.output());
    assertTrue(check.output().contains("[FAIL] jcustos-rest differs from this checkout"), check.output());
    assertTrue(check.output().contains("differs: references/TokenStore.java.tmpl"), check.output());
    assertTrue(check.output().contains("differs: references/RestServer.java.tmpl"), check.output());
    assertTrue(check.output().contains("differs: references/SessionsHandler.java.tmpl"), check.output());
    assertTrue(check.output().contains("no stamp:"), check.output());

    Run install = script();
    assertEquals(0, install.exitCode(), install.output());
    Run again = script("--check");
    assertEquals(0, again.exitCode(), again.output());
    assertTrue(again.output().contains("Every checked skill matches this checkout."), again.output());
    for (String file : staleOnly) {
      assertFalse(Files.exists(skills.resolve(file)), file + " survived the installation");
    }
    assertEquals(List.of(), SkillTemplateParityTest.differingTemplates(
        skills.resolve("jcustos-rest/references")));
  }

  @Test
  @DisplayName("a freshly installed jcustos-rest renders exactly the demo the security tests run")
  void freshlyInstalledRestSkillRendersTheTestedDemo() throws IOException {
    Run install = script("jcustos-rest");
    assertEquals(0, install.exitCode(), install.output());
    assertTrue(Files.isRegularFile(skills.resolve("jcustos-rest").resolve(STAMP)));
    assertEquals(List.of(), SkillTemplateParityTest.differingTemplates(
        skills.resolve("jcustos-rest/references")));
    Path source = SkillSources.skillsDirectory().resolve("jcustos-rest/references/TokenStore.java.tmpl");
    assertArrayEquals(Files.readAllBytes(source),
        Files.readAllBytes(skills.resolve("jcustos-rest/references/TokenStore.java.tmpl")));
  }

  @Test
  @DisplayName("a changed, an added and a removed file are reported; reinstalling clears them")
  void changedAddedAndRemovedFilesAreReported() throws IOException {
    assertEquals(0, script("jcustos-rest", "jcustos-vaadin").exitCode());
    assertEquals(0, script("--check").exitCode());

    Files.writeString(skills.resolve("jcustos-rest/references/TokenStore.java.tmpl"), "// edited\n",
        StandardOpenOption.APPEND);
    Files.writeString(skills.resolve("jcustos-rest/references/Extra.java.tmpl"), "class Extra {}\n");
    Files.delete(skills.resolve("jcustos-vaadin/SKILL.md"));

    Run check = script("--check");
    assertEquals(1, check.exitCode(), check.output());
    assertTrue(check.output().contains("differs: references/TokenStore.java.tmpl"), check.output());
    assertTrue(check.output().contains("extra:   references/Extra.java.tmpl"), check.output());
    assertTrue(check.output().contains("missing: SKILL.md"), check.output());
    assertTrue(check.output().contains("edited:  the files no longer match the manifest of the stamp"),
        check.output());

    assertEquals(0, script("jcustos-rest", "jcustos-vaadin").exitCode());
    Run again = script("--check");
    assertEquals(0, again.exitCode(), again.output());
    assertFalse(Files.exists(skills.resolve("jcustos-rest/references/Extra.java.tmpl")));
  }

  @Test
  @DisplayName("a copy without stamp is reported even when every file matches")
  void missingStampIsReported() throws IOException {
    assertEquals(0, script("jcustos-rest").exitCode());
    Files.delete(skills.resolve("jcustos-rest").resolve(STAMP));

    Run check = script("--check");
    assertEquals(1, check.exitCode(), check.output());
    assertTrue(check.output().contains("no stamp: " + STAMP + " is missing"), check.output());
    assertFalse(check.output().contains("differs:"), check.output());
  }

  @Test
  @DisplayName("the stamp records version, commit and the SHA-256 of every installed file")
  void stampRecordsVersionCommitAndManifest() throws IOException {
    assertEquals(0, script("jcustos-rest").exitCode());
    Path installed = skills.resolve("jcustos-rest");
    List<String> stamp = Files.readAllLines(installed.resolve(STAMP));

    assertTrue(stamp.contains("skill: jcustos-rest"), stamp.toString());
    assertTrue(stamp.contains("jcustos-version: " + SkillVersionBindingTest.releaseVersion()),
        stamp.toString());
    String head = output("git", "-C", repository.toString(), "rev-parse", "HEAD").strip();
    if (!head.isEmpty()) {
      assertTrue(stamp.contains("commit: " + head), stamp.toString());
    }
    Map<String, String> expected = sha256Manifest(SkillSources.skillsDirectory().resolve("jcustos-rest"));
    Map<String, String> recorded = new TreeMap<>();
    for (String line : stamp.subList(stamp.indexOf("manifest:") + 1, stamp.size())) {
      recorded.put(line.substring(66), line.substring(0, 64));
    }
    assertEquals(expected, recorded);
  }

  @Test
  @DisplayName("an installed skill the checkout no longer ships is reported; only a stamped one is removed")
  void skillNoLongerShippedIsReported() throws IOException {
    assertEquals(0, script().exitCode());
    Path stamped = skills.resolve("jcustos-retired");
    Path manual = skills.resolve("jcustos-handmade");
    Files.createDirectories(stamped);
    Files.createDirectories(manual);
    Files.writeString(stamped.resolve("SKILL.md"), "---\nname: jcustos-retired\n---\n");
    Files.copy(skills.resolve("jcustos-rest").resolve(STAMP), stamped.resolve(STAMP));
    Files.writeString(manual.resolve("SKILL.md"), "---\nname: jcustos-handmade\n---\n");

    Run check = script("--check");
    assertEquals(1, check.exitCode(), check.output());
    assertTrue(check.output().contains("jcustos-retired is installed in"), check.output());
    assertTrue(check.output().contains("jcustos-handmade is installed in"), check.output());

    Run install = script();
    assertEquals(0, install.exitCode(), install.output());
    assertFalse(Files.exists(stamped), install.output());
    assertTrue(Files.exists(manual.resolve("SKILL.md")), install.output());
    assertTrue(install.output().contains("jcustos-handmade is not shipped by this checkout"), install.output());
  }

  @Test
  @DisplayName("no installed skill is not a difference")
  void nothingInstalledIsNoDifference() {
    Run check = script("--check");
    assertEquals(0, check.exitCode(), check.output());
    assertTrue(check.output().contains("nothing to compare"), check.output());
  }

  @Test
  @DisplayName("a name that is not a plain jcustos-* skill name is refused before anything is touched")
  void skillNamesStayInsideTheSkillDirectory() {
    for (String name : List.of("../jcustos-rest", "jcustos-rest/../..", "jcustos-", "other-skill", "jcustos-A")) {
      Run run = script(name);
      assertEquals(64, run.exitCode(), name + ": " + run.output());
    }
    assertFalse(Files.exists(skills), "nothing may be created");
  }

  @Test
  @DisplayName("--check-versions holds every version mark to the reactor; --set-version writes them")
  void versionMarksFollowTheReactor() throws IOException {
    Run repositoryCheck = script("--check-versions");
    assertEquals(0, repositoryCheck.exitCode(), repositoryCheck.output());

    Path sources = temp.resolve("sources");
    copyTree(SkillSources.skillsDirectory(), sources);
    Map<String, String> environment = Map.of("JCUSTOS_SKILL_SOURCES", sources.toString());

    assertEquals(0, script(environment, "--set-version", "99.01.02").exitCode());
    assertTrue(Files.readString(sources.resolve("jcustos-rest/SKILL.md"))
        .contains("metadata:\n  jcustos-version: \"99.01.02\"\n---\n"));
    Run stale = script(environment, "--check-versions");
    assertEquals(1, stale.exitCode(), stale.output());
    assertTrue(stale.output().contains("jcustos-rest/SKILL.md is written for 99.01.02"), stale.output());
    assertTrue(stale.output().contains(
        "jcustos-vaadin/references/pom-snippet.xml.tmpl pins jcustos.version 99.01.02"), stale.output());

    assertEquals(0, script(environment, "--set-version").exitCode());
    assertEquals(0, script(environment, "--check-versions").exitCode());
    assertEquals(sha256Manifest(SkillSources.skillsDirectory()), sha256Manifest(sources),
        "--set-version without a version restores the repository state");
    assertEquals(64, script(environment, "--set-version", "1.2").exitCode());
  }

  // --- helpers -------------------------------------------------------------------------------

  private Run script(String... arguments) {
    return script(Map.of(), arguments);
  }

  private Run script(Map<String, String> environment, String... arguments) {
    List<String> command = new ArrayList<>(List.of("bash",
        repository.resolve(SkillSources.INSTALL_SCRIPT).toString()));
    command.addAll(List.of(arguments));
    ProcessBuilder builder = new ProcessBuilder(command).directory(repository.toFile())
        .redirectErrorStream(true);
    builder.environment().remove("JCUSTOS_SKILL_SOURCES");
    builder.environment().put("CLAUDE_SKILLS_DIR", skills.toString());
    builder.environment().put("HOME", temp.resolve("home").toString());
    builder.environment().putAll(environment);
    try {
      Process process = builder.start();
      String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
      assertTrue(process.waitFor(2, TimeUnit.MINUTES), "install-skills.sh did not end");
      return new Run(process.exitValue(), output);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(e);
    }
  }

  private static boolean succeeds(String... command) {
    try {
      Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
      process.getInputStream().readAllBytes();
      return process.waitFor(2, TimeUnit.MINUTES) && process.exitValue() == 0;
    } catch (IOException e) {
      return false;
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return false;
    }
  }

  private static String output(String... command) {
    try {
      Process process = new ProcessBuilder(command).start();
      String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
      return process.waitFor(1, TimeUnit.MINUTES) && process.exitValue() == 0 ? output : "";
    } catch (IOException e) {
      return "";
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return "";
    }
  }

  /** Files of the installed copy (relative to the skill directory) the checkout does not ship. */
  private static List<String> filesMissingFromTheCheckout(Path installed) throws IOException {
    Path checkout = SkillSources.skillsDirectory();
    try (Stream<Path> files = Files.walk(installed)) {
      return files.filter(Files::isRegularFile)
          .map(file -> installed.relativize(file).toString())
          .filter(relative -> !Files.exists(checkout.resolve(relative)))
          .sorted()
          .toList();
    }
  }

  /** Relative path to SHA-256 of every file below {@code dir}, without stamps and .DS_Store. */
  private static Map<String, String> sha256Manifest(Path dir) throws IOException {
    Map<String, String> manifest = new TreeMap<>();
    try (Stream<Path> files = Files.walk(dir)) {
      for (Path file : files.filter(Files::isRegularFile).toList()) {
        String name = file.getFileName().toString();
        if (name.equals(STAMP) || name.equals(".DS_Store")) {
          continue;
        }
        manifest.put(dir.relativize(file).toString().replace('\\', '/'), sha256(Files.readAllBytes(file)));
      }
    }
    return manifest;
  }

  private static String sha256(byte[] content) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(content));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  private static void copyTree(Path from, Path to) throws IOException {
    try (Stream<Path> files = Files.walk(from)) {
      for (Path file : files.toList()) {
        Path target = to.resolve(from.relativize(file).toString());
        if (Files.isDirectory(file)) {
          Files.createDirectories(target);
        } else {
          Files.copy(file, target);
        }
      }
    }
  }
}
