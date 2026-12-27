package eu.jsentinel.jcustos.demo.skill.standalone;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The skill templates carry the fixes of SL061, SL062, SL069, SL082, SL086, SL092, SL095 and
 * SL108, so a project generated
 * from them does not get the old behaviour back. The demos are tested by behaviour; this test
 * reads the templates and the demo sources of all adapters.
 */
@DisplayName("Skill templates carry SL061 / SL062 / SL069 / SL082 / SL086 / SL092 / SL095 / SL108")
class SkillTemplateFindingsTest {

  private static final String SKILLS = "docs/skills/claude";

  @Test
  @DisplayName("SL082: every user-directory persistence refuses a foreign root instead of replacing it")
  void foreignRootIsRefusedEverywhere() throws IOException {
    Path root = repositoryRoot();
    List<Path> sources = List.of(
        root.resolve(SKILLS).resolve("jcustos-standalone-persistence/references/EclipseStoreUserDirectoryPersistence.java.tmpl"),
        root.resolve(SKILLS).resolve("jcustos-rest-persistence/references/EclipseStoreUserDirectoryPersistence.java.tmpl"),
        root.resolve(SKILLS).resolve("jcustos-vaadin-persistence/references/EclipseStoreUserDirectoryPersistence.java.tmpl"),
        demoSource(root, "demo-jcustos-standalone-persistence", "standalone"),
        demoSource(root, "demo-jcustos-standalone-hardening", "standalone"),
        demoSource(root, "demo-jcustos-rest-persistence", "rest"),
        demoSource(root, "demo-jcustos-rest-hardening", "rest"),
        demoSource(root, "demo-jcustos-vaadin-persistence", "vaadin"),
        demoSource(root, "demo-jcustos-vaadin-hardening", "vaadin"));
    for (Path source : sources) {
      String text = Files.readString(source);
      assertTrue(text.contains("FOREIGN_ROOT_CODE = \"persistence/foreign-root\""), source.toString());
      assertTrue(text.contains("if (existing == null) {"), source.toString());
      assertTrue(text.contains("} else if (existing instanceof AppUsersRoot loaded) {"), source.toString());
      assertTrue(text.contains("foreignRoot(existing"), source.toString());
      assertFalse(text.contains("if (existing instanceof AppUsersRoot loaded) {\n      this.root = loaded;\n    } else {"),
          "the old replace-anything branch is gone: " + source);
    }
  }

  @Test
  @DisplayName("SL061: no PasswordPreflight claims to check every new or changed password")
  void preflightCommentIsAccurate() throws IOException {
    Path root = repositoryRoot();
    List<Path> sources = List.of(
        root.resolve(SKILLS).resolve("jcustos-standalone-hardening/references/PasswordPreflight.java.tmpl"),
        root.resolve(SKILLS).resolve("jcustos-rest-hardening/references/PasswordPreflight.java.tmpl"),
        root.resolve(SKILLS).resolve("jcustos-vaadin-hardening/references/PasswordPreflight.java.tmpl"),
        root.resolve("demo-jcustos-standalone-hardening/src/main/java/eu/jsentinel/jcustos/demo/skill/standalone/security/services/PasswordPreflight.java"),
        root.resolve("demo-jcustos-rest-hardening/src/main/java/eu/jsentinel/jcustos/demo/skill/rest/security/services/PasswordPreflight.java"),
        root.resolve("demo-jcustos-vaadin-hardening/src/main/java/eu/jsentinel/jcustos/demo/skill/vaadin/security/services/PasswordPreflight.java"));
    for (Path source : sources) {
      String text = Files.readString(source);
      assertFalse(text.contains("before any new / changed password"), source.toString());
      assertFalse(text.contains("Every password the application accepts passes here"), source.toString());
      assertTrue(text.contains("SL061"), source.toString());
    }
  }

  @Test
  @DisplayName("SL061 / SL062 / SL069: the layer templates carry the account contract and the audit reader")
  void layerTemplatesCarryTheContract() throws IOException {
    Path references = repositoryRoot().resolve(SKILLS).resolve("jcustos-standalone/references");
    String directory = Files.readString(references.resolve("UserDirectory.java.tmpl"));
    assertTrue(directory.contains("Result<{{SUBJECT_TYPE}}, PasswordRejected> addUser("), directory);
    assertTrue(directory.contains("long highestIssuedId();"));
    String inMemory = Files.readString(references.resolve("InMemoryUserDirectory.java.tmpl"));
    assertTrue(inMemory.contains("passwordPolicy.validate(password)"));
    assertTrue(inMemory.contains("requireNewIdentity(username, user);"));
    assertFalse(inMemory.contains("<<<<<<<"), "no merge markers");
    assertTrue(Files.readString(references.resolve("AuditReader.java.tmpl"))
        .contains("@RequiresPermission(\"audit:read\")"));
    assertTrue(Files.isRegularFile(references.resolve("SecurityAuditReader.java.tmpl")));
    assertTrue(Files.isRegularFile(references.resolve("PasswordRejected.java.tmpl")));
    Path persistence = repositoryRoot().resolve(SKILLS).resolve("jcustos-standalone-persistence/references");
    String persistent = Files.readString(persistence.resolve("PersistentUserDirectory.java.tmpl"));
    assertTrue(persistent.contains("passwordPolicy.validate(password)"));
    assertTrue(persistent.contains("requireNewIdentity(username, user);"));
    // SL061: an application rule goes on top of the account policy, for the first administrator too
    assertTrue(persistent.contains("BootstrapBuilder.accountPasswordPolicy(\n"
        + "        Objects.requireNonNull(passwordPolicy, \"passwordPolicy\"))"));
    assertTrue(inMemory.contains("BootstrapBuilder.accountPasswordPolicy(\n"
        + "        Objects.requireNonNull(passwordPolicy, \"passwordPolicy\"))"));
    assertTrue(Files.readString(persistence.resolve("BootstrapWiring.java.tmpl"))
        .contains("BootstrapBuilder.accountPasswordPolicy(directory.passwordPolicy())"));
    String builder = Files.readString(references.resolve("BootstrapBuilder.java.tmpl"));
    assertTrue(builder.contains("public static PasswordPolicy accountPasswordPolicy(PasswordPolicy additional)"));
    // SL069: the window is queried without a count limit, and its end is kept
    String reader = Files.readString(references.resolve("SecurityAuditReader.java.tmpl"));
    assertTrue(reader.contains("null, UNLIMITED);"));
    assertTrue(reader.contains("window.subList(Math.max(0, window.size() - limit), window.size())"));
  }

  @Test
  @DisplayName("SL095: no PasswordPreflight lets a failed breach check pass as ALLOW; the first administrator is BLOCK")
  void preflightDoesNotFailOpenSilently() throws IOException {
    Path root = repositoryRoot();
    List<Path> sources = List.of(
        root.resolve(SKILLS).resolve("jcustos-standalone-hardening/references/PasswordPreflight.java.tmpl"),
        root.resolve(SKILLS).resolve("jcustos-rest-hardening/references/PasswordPreflight.java.tmpl"),
        root.resolve(SKILLS).resolve("jcustos-vaadin-hardening/references/PasswordPreflight.java.tmpl"),
        root.resolve("demo-jcustos-standalone-hardening/src/main/java/eu/jsentinel/jcustos/demo/skill/standalone/security/services/PasswordPreflight.java"),
        root.resolve("demo-jcustos-rest-hardening/src/main/java/eu/jsentinel/jcustos/demo/skill/rest/security/services/PasswordPreflight.java"),
        root.resolve("demo-jcustos-vaadin-hardening/src/main/java/eu/jsentinel/jcustos/demo/skill/vaadin/security/services/PasswordPreflight.java"));
    for (Path source : sources) {
      String text = Files.readString(source);
      assertFalse(text.contains("CheckFailurePolicy.ALLOW"), source.toString());
      assertTrue(text.contains("CheckFailurePolicy.WARN"), source.toString());
      assertTrue(text.contains("CheckFailurePolicy.BLOCK"), source.toString());
      assertTrue(text.contains("\"password1234\""), "long weak entries: " + source);
    }
    for (String skill : List.of("jcustos-standalone-hardening", "jcustos-rest-hardening")) {
      assertTrue(Files.readString(root.resolve(SKILLS).resolve(skill)
              .resolve("references/HardeningBootstrapExtension.java.tmpl"))
          .contains("return PasswordPreflight.firstAdministratorPolicy(base);"), skill);
    }
    assertTrue(Files.readString(root.resolve(SKILLS)
            .resolve("jcustos-vaadin-hardening/references/PreflightPasswordPolicy.java.tmpl"))
        .contains("PasswordPreflight.screenFirstAdministrator(password)"));
  }

  @Test
  @DisplayName("SL086 / SL092 / SL108: the Main templates evaluate the runtime, register a logout service and read secrets without echo")
  void mainTemplatesCarryTheFixes() throws IOException {
    Path root = repositoryRoot();
    for (String skill : List.of("jcustos-standalone", "jcustos-standalone-persistence")) {
      Path references = root.resolve(SKILLS).resolve(skill).resolve("references");
      String main = Files.readString(references.resolve("Main.java.tmpl"));
      assertTrue(main.contains("JCustosBootstrapMode.{{BOOTSTRAP_PROFILE}};"), skill);
      assertTrue(main.contains("requireNoErrors(runtime);"), skill);
      assertTrue(main.contains(".logout(logoutService(authn))"), skill);
      assertTrue(main.contains("new SubjectClearingLogoutService<>("), skill);
      assertTrue(main.contains("loginFlow.logout();"), skill);
      assertTrue(main.contains("char[] password = readSecret(\"Password\");"), skill);
      assertTrue(main.contains("Arrays.fill(password, '\\0');"), skill);
      assertFalse(main.contains("String password = in.readLine();"), skill);
    }
    assertTrue(Files.readString(root.resolve(SKILLS)
            .resolve("jcustos-standalone-persistence/references/Main.java.tmpl"))
        .contains("char[] token = readSecret(\"Token\");"));
    assertTrue(Files.readString(root.resolve(SKILLS)
            .resolve("jcustos-standalone/references/Credentials.java.tmpl"))
        .contains("record Credentials(String username, char[] password)"));
    // the hardening layer renders the Main template with STRICT
    assertTrue(Files.readString(root.resolve(SKILLS).resolve("jcustos-standalone-hardening/SKILL.md"))
        .contains("| `{{BOOTSTRAP_PROFILE}}` | `STRICT` (never `DEVELOPMENT`) |"));
  }

  @Test
  @DisplayName("SL086: the persistence template rendered with STRICT is the code of the tested reference CLI")
  void persistenceMainTemplateRendersToTheReference() throws IOException {
    Path root = repositoryRoot();
    String rendered = Files.readString(root.resolve(SKILLS)
            .resolve("jcustos-standalone-persistence/references/Main.java.tmpl"))
        .replace("{{BASE_PACKAGE}}", "eu.jsentinel.jcustos.demo.skill.standalone")
        .replace("{{SUBJECT_TYPE}}", "User")
        .replace("{{BOOTSTRAP_PROFILE}}", "STRICT");
    String reference = Files.readString(root.resolve(
        "demo-jcustos-standalone-persistence/src/main/java/eu/jsentinel/jcustos/demo/skill/standalone/Main.java"));
    assertEquals(codeOnly(reference), codeOnly(rendered),
        "the template and the demo differ outside comments - regenerate the template from the demo");
  }

  /** The source without comment lines, so the template may explain its slot in its own words. */
  private static String codeOnly(String source) {
    return source.lines()
        .filter(line -> {
          String trimmed = line.strip();
          return !(trimmed.startsWith("*") || trimmed.startsWith("/**") || trimmed.startsWith("//"));
        })
        .reduce(new StringBuilder(), (text, line) -> text.append(line).append('\n'),
            StringBuilder::append)
        .toString();
  }

  private static Path demoSource(Path root, String module, String adapter) {
    return root.resolve(module).resolve("src/main/java/eu/jsentinel/jcustos/demo/skill").resolve(adapter)
        .resolve("security/model/EclipseStoreUserDirectoryPersistence.java");
  }

  private static Path repositoryRoot() {
    for (Path dir = Path.of("").toAbsolutePath(); dir != null; dir = dir.getParent()) {
      if (Files.isDirectory(dir.resolve(SKILLS))) {
        return dir;
      }
    }
    return Assumptions.abort("the skill sources are not part of this source tree: " + SKILLS);
  }
}
