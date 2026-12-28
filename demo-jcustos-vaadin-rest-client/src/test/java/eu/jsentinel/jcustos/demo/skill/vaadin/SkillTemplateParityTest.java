/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */
package eu.jsentinel.jcustos.demo.skill.vaadin;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB79: the {@code jcustos-vaadin-rest-client} skill renders the backend revocation that
 * {@link BackendLogoutRevocationBrowserlessTest} proves in this demo. The new templates,
 * rendered with the demo's slot values, equal the demo sources byte for byte; the demo's
 * bootstrap listener carries the rendered {@code logoutService} patch, so a generated
 * application registers the revoking decorator; the services file registers the
 * session-destroy hook; and the skill's {@code RestBackendClient} offers the two calls the
 * decorator and the hook use.
 */
@DisplayName("SB79 — the rest-client skill renders the backend revocation of the demo")
class SkillTemplateParityTest {

  private static final String BASE_PACKAGE = "eu.jsentinel.jcustos.demo.skill.vaadin";
  private static final Path SOURCES = Path.of("src", "main", "java", "eu", "jsentinel", "jcustos",
      "demo", "skill", "vaadin");
  private static final String SKILL = "jcustos-vaadin-rest-client";

  @ParameterizedTest(name = "{0} = {1}")
  @CsvSource({
      "BackendRevokingLogoutService.java.tmpl, security/BackendRevokingLogoutService.java",
      "BackendRevocationInitListener.java.tmpl, security/bootstrap/BackendRevocationInitListener.java"
  })
  void templateRendersToTheDemoSource(String template, String source) throws IOException {
    assertEquals(render(template), Files.readString(SOURCES.resolve(source)),
        template + " and the demo's " + source + " differ - regenerate the template from the demo");
  }

  /**
   * SL104: the role evaluator and its annotation come from the base skill {@code jcustos-vaadin}
   * unchanged, so this demo tests the code a generated application copies.
   */
  @ParameterizedTest(name = "{0} = {1}")
  @CsvSource({
      "RoleAccessEvaluator.java.tmpl, security/roles/RoleAccessEvaluator.java",
      "VisibleFor.java.tmpl, security/roles/VisibleFor.java"
  })
  void baseSkillTemplateRendersToTheDemoSource(String template, String source) throws IOException {
    String rendered = Files.readString(
            skillsDirectory().resolve("jcustos-vaadin").resolve("references").resolve(template))
        .replace("{{BASE_PACKAGE}}", BASE_PACKAGE)
        .replace("{{SUBJECT_TYPE}}", "User")
        .replace("{{SUBJECT_PREFIX}}", "My");
    assertEquals(rendered, Files.readString(SOURCES.resolve(source)),
        template + " and the demo's " + source + " differ - regenerate the demo from the template");
  }

  @Test
  @DisplayName("the bootstrap listener registers BackendRevokingLogoutService as the skill's patch says")
  void bootstrapListenerCarriesTheLogoutServicePatch() throws IOException {
    String patch = render("JCustosBootstrapInitListener-logoutService.java.snippet");
    String listener = Files.readString(
        SOURCES.resolve("security/bootstrap/JCustosBootstrapInitListener.java"));
    assertTrue(patch.contains("return new BackendRevokingLogoutService("),
        "the patch must wrap the local logout service");
    assertTrue(listener.contains(patch),
        "the demo's bootstrap listener must contain the rendered patch verbatim");
    assertTrue(listener.contains(".logout(logoutService(authn))"),
        "the patched method is the one passed to .logout(...)");
  }

  @Test
  @DisplayName("the session-destroy hook is registered as Vaadin service init listener")
  void sessionDestroyHookIsRegistered() throws IOException {
    String services = Files.readString(Path.of("src", "main", "resources", "META-INF", "services",
        "com.vaadin.flow.server.VaadinServiceInitListener"));
    assertTrue(services.lines().anyMatch(
            line -> line.equals(BASE_PACKAGE + ".security.bootstrap.BackendRevocationInitListener")),
        services);
  }

  @Test
  @DisplayName("the skill's RestBackendClient offers revoke(token) and tokenOf(session), and logout() uses revoke")
  void restBackendClientTemplateOffersTheRevocationCalls() throws IOException {
    String client = render("RestBackendClient.java.tmpl");
    assertTrue(client.contains("public static void revoke(String token)"), "revoke(String)");
    assertTrue(client.contains("public static String tokenOf(VaadinSession session)"),
        "tokenOf(VaadinSession)");
    assertTrue(client.contains("      revoke(token);"), "logout() delegates to revoke(...)");
  }

  @Test
  @DisplayName("SKILL.md lists the new templates and the listener patch")
  void skillListsTheNewTemplates() throws IOException {
    String skill = Files.readString(skillsDirectory().resolve(SKILL).resolve("SKILL.md"));
    for (String name : new String[] {"BackendRevokingLogoutService.java.tmpl",
        "BackendRevocationInitListener.java.tmpl",
        "JCustosBootstrapInitListener-logoutService.java.snippet"}) {
      assertTrue(skill.contains("`" + name + "`"), "SKILL.md does not list " + name);
    }
  }

  private static String render(String template) throws IOException {
    return Files.readString(skillsDirectory().resolve(SKILL).resolve("references").resolve(template))
        .replace("{{BASE_PACKAGE}}", BASE_PACKAGE)
        .replace("{{REST_BASE_URL}}", "http://localhost:8081");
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
