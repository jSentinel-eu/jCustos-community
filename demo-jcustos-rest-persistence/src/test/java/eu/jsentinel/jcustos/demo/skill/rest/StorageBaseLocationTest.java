package eu.jsentinel.jcustos.demo.skill.rest;

import eu.jsentinel.jcustos.demo.skill.rest.security.storage.AppStoragePaths;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL096 (CWE-538, CWE-1188): the persistence skills placed the store - password hashes, roles,
 * session and audit records, the bootstrap token - relative to the working directory, which is
 * the project directory under {@code exec:java} or an IDE, and nothing kept it out of a commit.
 * {@link AppStoragePaths#requireSafeBaseDir(JCustosBootstrapMode)} now refuses a relative base in
 * {@code PRODUCTION} and {@code STRICT} and warns about it otherwise, and warns about a base
 * inside a git work tree. The three skills tell the agent to ignore the store in the generated
 * project's {@code .gitignore}.
 *
 * <p>Real {@link AppStoragePaths} of this demo, real directories under a temporary folder; the
 * WARN lines are read from the standard error stream the demo logs to. No mocks.
 */
@DisplayName("SL096 - the storage base is absolute and outside version control")
class StorageBaseLocationTest {

  private static final List<String> SKILLS = List.of("jcustos-rest-persistence",
      "jcustos-vaadin-persistence", "jcustos-standalone-persistence");

  private String previous;

  @BeforeEach
  void remember() {
    previous = System.getProperty(AppStoragePaths.PROPERTY);
  }

  @AfterEach
  void restore() {
    if (previous == null) {
      System.clearProperty(AppStoragePaths.PROPERTY);
    } else {
      System.setProperty(AppStoragePaths.PROPERTY, previous);
    }
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(value = JCustosBootstrapMode.class, names = {"PRODUCTION", "STRICT"})
  @DisplayName("a relative base is refused in PRODUCTION and STRICT, naming app.storage.dir")
  void relativeBase_isRefusedInProductionAndStrict(JCustosBootstrapMode mode) {
    System.setProperty(AppStoragePaths.PROPERTY, "./data/sl096");

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> AppStoragePaths.requireSafeBaseDir(mode));

    assertTrue(refused.getMessage().startsWith(AppStoragePaths.RELATIVE_BASE_DIR),
        refused.getMessage());
    assertTrue(refused.getMessage().contains("-D" + AppStoragePaths.PROPERTY), refused.getMessage());
  }

  @Test
  @DisplayName("the built-in default is relative, so a deployment without app.storage.dir is refused")
  void builtInDefault_isRefusedInStrict() {
    System.clearProperty(AppStoragePaths.PROPERTY);

    assertFalse(Path.of(AppStoragePaths.DEFAULT).isAbsolute(), "premise: the slot default");
    assertThrows(IllegalStateException.class,
        () -> AppStoragePaths.requireSafeBaseDir(JCustosBootstrapMode.STRICT));
  }

  @Test
  @DisplayName("in DEVELOPMENT a relative base starts with a WARN")
  void relativeBase_warnsInDevelopment() {
    System.setProperty(AppStoragePaths.PROPERTY, "./data/sl096");

    String log = captureStdErr(() ->
        AppStoragePaths.requireSafeBaseDir(JCustosBootstrapMode.DEVELOPMENT));

    assertTrue(log.contains("WARN") && log.contains(AppStoragePaths.RELATIVE_BASE_DIR), log);
  }

  @Test
  @DisplayName("an absolute base inside a git work tree starts with a WARN in every mode")
  void baseInWorkTree_warns(@TempDir Path work) throws IOException {
    Path project = Files.createDirectories(work.resolve("project"));
    Files.createDirectories(project.resolve(".git"));
    Path store = project.resolve("data").resolve("store");
    System.setProperty(AppStoragePaths.PROPERTY, store.toString());

    String log = captureStdErr(() ->
        AppStoragePaths.requireSafeBaseDir(JCustosBootstrapMode.STRICT));

    assertTrue(log.contains("WARN") && log.contains(AppStoragePaths.BASE_DIR_IN_WORK_TREE), log);
    assertTrue(log.contains(project.toAbsolutePath().normalize().toString()), log);
  }

  @Test
  @DisplayName("an absolute base outside any work tree starts quietly")
  void absoluteBaseOutsideWorkTree_isAccepted(@TempDir Path work) {
    Path store = work.resolve("store");
    System.setProperty(AppStoragePaths.PROPERTY, store.toString());

    String[] log = new String[1];
    Path base = capture(log, () -> AppStoragePaths.requireSafeBaseDir(JCustosBootstrapMode.STRICT));

    assertEquals(store, base);
    if (AppStoragePathsProbe.insideAWorkTree(work)) {
      return; // the temporary folder of this machine lies in a work tree; nothing to assert
    }
    assertFalse(log[0].contains(AppStoragePaths.BASE_DIR_IN_WORK_TREE), log[0]);
    assertFalse(log[0].contains(AppStoragePaths.RELATIVE_BASE_DIR), log[0]);
  }

  @Test
  @DisplayName("every persistence skill tells the agent to ignore the store and to set an absolute base")
  void skills_documentTheGitignoreStep() throws IOException {
    for (String skill : SKILLS) {
      String text = Files.readString(SkillSourcesRoot.skills().resolve(skill).resolve("SKILL.md"));
      assertTrue(text.contains("### Keep the store out of version control (SL096"), skill);
      assertTrue(text.contains("/data/\n   *.token"), skill + ": the .gitignore lines");
      assertTrue(text.contains("**absolute** directory outside"), skill);
      String paths = Files.readString(SkillSourcesRoot.skills().resolve(skill)
          .resolve("references").resolve("AppStoragePaths.java.tmpl"));
      assertTrue(paths.contains("public static Path requireSafeBaseDir(JCustosBootstrapMode mode)"),
          skill);
    }
    String server = Files.readString(SkillSourcesRoot.skills().resolve("jcustos-rest-persistence")
        .resolve("references").resolve("RestServer.java.tmpl"));
    assertTrue(server.contains("AppStoragePaths.requireSafeBaseDir(mode);"), "RestServer.start");
    String main = Files.readString(SkillSourcesRoot.skills()
        .resolve("jcustos-standalone-persistence").resolve("references").resolve("Main.java.tmpl"));
    assertTrue(main.contains("AppStoragePaths.requireSafeBaseDir(MODE);"), "Main.installSecurity");
  }

  // ── helpers ────────────────────────────────────────────────────

  private static String captureStdErr(Runnable action) {
    String[] log = new String[1];
    capture(log, () -> {
      action.run();
      return null;
    });
    return log[0];
  }

  private static synchronized <T> T capture(String[] log, Supplier<T> action) {
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      return action.get();
    } finally {
      System.setErr(original);
      log[0] = captured.toString(StandardCharsets.UTF_8);
    }
  }

  /** Whether a directory on the path of {@code dir} holds a {@code .git} entry. */
  private static final class AppStoragePathsProbe {
    static boolean insideAWorkTree(Path dir) {
      for (Path candidate = dir.toAbsolutePath(); candidate != null;
           candidate = candidate.getParent()) {
        if (Files.exists(candidate.resolve(".git"))) {
          return true;
        }
      }
      return false;
    }
  }

  /** The skill sources of this checkout. */
  private static final class SkillSourcesRoot {
    static Path skills() {
      Path skills = Path.of("docs", "skills", "claude");
      for (Path dir = Path.of("").toAbsolutePath(); dir != null; dir = dir.getParent()) {
        if (Files.isDirectory(dir.resolve(skills))) {
          return dir.resolve(skills);
        }
      }
      return org.junit.jupiter.api.Assumptions.abort("the skill sources are not part of this tree");
    }
  }
}
