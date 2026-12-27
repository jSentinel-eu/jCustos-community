package eu.jsentinel.jcustos.demo.skill.rest;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB35: the security tests of this module ({@code RestSkillDemoSecurityTest}: loopback binding,
 * a deleted user's token refused, role routes apart from user routes, 429 and
 * {@code LoginFailed} for repeated failures, no token from {@code GET /api/sessions}) only speak
 * for applications rendered from the {@code jcustos-rest} skill if the skill renders exactly this
 * demo. Each template, rendered with the demo's slot values, must equal the demo source byte for
 * byte; {@link #differingTemplates(Path)} applies the same comparison to an installed copy of the
 * skill ({@code SkillInstallScriptTest}).
 *
 * <p>{@code Subject.java.tmpl} is left out: the demo's {@code User} record has the same
 * components, but not the template's defensive copy of the role set, which only matters for the
 * Eclipse-Store layer.
 */
@DisplayName("SB35 — the jcustos-rest templates render to the tested demo source")
class SkillTemplateParityTest {

  private static final Path SOURCES = Path.of("src", "main", "java", "eu", "jsentinel", "jcustos",
      "demo", "skill", "rest");
  private static final Path SERVICES = Path.of("src", "main", "resources", "META-INF", "services",
      "eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.BootstrapExtension");

  /** The slot values the demo was rendered with ({@code RestServer.DEFAULT_PORT} is 8081). */
  private static final Map<String, String> SLOTS = Map.of(
      "{{BASE_PACKAGE}}", "eu.jsentinel.jcustos.demo.skill.rest",
      "{{SUBJECT_TYPE}}", "User",
      "{{SUBJECT_PREFIX}}", "My",
      "{{REST_PORT}}", "8081",
      "{{BOOTSTRAP_PROFILE}}", "DEVELOPMENT",
      "{{ADMIN_USERNAME}}", "admin",
      "{{ADMIN_PASSWORD}}", "admin",
      "{{USER_USERNAME}}", "user",
      "{{USER_PASSWORD}}", "user");

  /** Template below {@code jcustos-rest/references} and the demo file it renders to. */
  private static final Map<String, Path> TARGETS = targets();

  private static Map<String, Path> targets() {
    Map<String, Path> targets = new LinkedHashMap<>();
    java("TokenStore", "security/TokenStore", targets);
    java("TokenLogoutService", "security/TokenLogoutService", targets);
    java("Router", "Router", targets);
    java("RequestDeadline", "RequestDeadline", targets);
    java("RestServer", "RestServer", targets);
    java("SessionsHandler", "handlers/SessionsHandler", targets);
    java("UsersHandler", "handlers/UsersHandler", targets);
    java("AuthHandler", "handlers/AuthHandler", targets);
    java("AuditHandler", "handlers/AuditHandler", targets);
    java("MyRestSubjectResolver", "security/MyRestSubjectResolver", targets);
    java("SessionStoreProvider", "security/SessionStoreProvider", targets);
    java("InMemoryUserDirectory", "security/model/InMemoryUserDirectory", targets);
    java("UserDirectory", "security/model/UserDirectory", targets);
    java("UserDirectoryError", "security/model/UserDirectoryError", targets);
    java("VerifiedLogin", "security/model/VerifiedLogin", targets);
    java("UserDirectoryProvider", "security/model/UserDirectoryProvider", targets);
    java("Credentials", "security/model/Credentials", targets);
    java("AuthenticationService", "security/services/MyAuthenticationService", targets);
    java("AuthorizationService", "security/services/MyAuthorizationService", targets);
    java("AuthorizationRole", "security/roles/AuthorizationRole", targets);
    java("AppPermission", "security/permissions/AppPermission", targets);
    java("BootstrapBuilder", "security/bootstrap/BootstrapBuilder", targets);
    java("BootstrapExtension", "security/bootstrap/BootstrapExtension", targets);
    java("DefaultBootstrapExtension", "security/bootstrap/DefaultBootstrapExtension", targets);
    java("Json", "Json", targets);
    targets.put("services-BootstrapExtension.tmpl", SERVICES);
    return Map.copyOf(targets);
  }

  private static void java(String template, String source, Map<String, Path> targets) {
    targets.put(template + ".java.tmpl", SOURCES.resolve(source + ".java"));
  }

  static Stream<String> templates() {
    return TARGETS.keySet().stream().sorted();
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("templates")
  void templateRendersToTheDemoSource(String template) {
    Path references = SkillSources.skillsDirectory().resolve("jcustos-rest").resolve("references");
    assertEquals(render(references.resolve(template)), read(TARGETS.get(template)),
        template + " and the demo's " + TARGETS.get(template)
            + " differ - regenerate the template from the demo");
  }

  @Test
  @DisplayName("every Java template of the skill is compared, except Subject.java.tmpl")
  void everyTemplateIsCovered() throws IOException {
    Path references = SkillSources.skillsDirectory().resolve("jcustos-rest").resolve("references");
    Set<String> shipped = new TreeSet<>();
    try (Stream<Path> files = Files.list(references)) {
      files.map(file -> file.getFileName().toString())
          .filter(name -> name.endsWith(".java.tmpl") || name.startsWith("services-"))
          .forEach(shipped::add);
    }
    shipped.remove("Subject.java.tmpl");
    assertEquals(shipped, new TreeSet<>(TARGETS.keySet()));
  }

  /**
   * SB78 (CWE-400, CWE-770): the server templates of both REST skills run the
   * handlers on an executor of their own and bind to the loopback interface;
   * the router template bounds the body and the steps on the connection.
   */
  @ParameterizedTest(name = "{0}")
  @MethodSource("serverTemplates")
  @DisplayName("SB78 — the RestServer templates set an executor and bind to loopback")
  void serverTemplatesSetAnExecutorAndBindToLoopback(String skill) {
    String template = read(SkillSources.skillsDirectory().resolve(skill).resolve("references")
        .resolve("RestServer.java.tmpl"));
    assertTrue(template.contains("server.setExecutor("), skill + ": no handler executor");
    assertTrue(template.contains("new InetSocketAddress(InetAddress.getLoopbackAddress(), port)"),
        skill + ": not bound to loopback");
    assertTrue(template.contains("RequestDeadline.of("), skill + ": no step budget");
    assertTrue(template.contains("defaultJdkRequestTimeLimit(System.getProperties())"),
        skill + ": no JDK request time limit");
  }

  static Stream<String> serverTemplates() {
    return Stream.of("jcustos-rest", "jcustos-rest-persistence");
  }

  @Test
  @DisplayName("SB78 — the Router template reads at most MAX_BODY_BYTES within the step budget")
  void routerTemplateBoundsTheBody() {
    String template = read(SkillSources.skillsDirectory().resolve("jcustos-rest")
        .resolve("references").resolve("Router.java.tmpl"));
    assertTrue(template.contains("readNBytes(MAX_BODY_BYTES + 1)"), "unbounded body read");
    assertFalse(template.contains("getRequestBody().readAllBytes()"), "the unbounded read is back");
  }

  /**
   * The templates below {@code references} (a {@code jcustos-rest/references} directory, of the
   * repository or of an installed copy) that do not render to this module's sources. A template
   * that is missing counts as differing.
   */
  static List<String> differingTemplates(Path references) {
    List<String> differing = new ArrayList<>();
    for (String template : templates().toList()) {
      Path file = references.resolve(template);
      if (!Files.isRegularFile(file) || !render(file).equals(read(TARGETS.get(template)))) {
        differing.add(template);
      }
    }
    return differing;
  }

  private static String render(Path template) {
    String rendered = read(template);
    for (Map.Entry<String, String> slot : SLOTS.entrySet()) {
      rendered = rendered.replace(slot.getKey(), slot.getValue());
    }
    return rendered;
  }

  private static String read(Path file) {
    try {
      return Files.readString(file);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }
}
