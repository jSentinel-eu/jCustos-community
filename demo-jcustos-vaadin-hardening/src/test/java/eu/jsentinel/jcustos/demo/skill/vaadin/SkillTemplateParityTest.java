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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * SB31: the skill templates are what consumer projects copy, so the role administration and the
 * authorisation service of the templates must be the code this demo tests. Each template, rendered
 * with the demo's slot values, must equal the demo source byte for byte. SB40 adds the login path
 * the layer shares with the persistence layer: the user directory, the authentication service and
 * the login view. SL084 adds the role access evaluator, which authenticates before it reads the
 * role list. SL107 adds the session inventory and the layout's sign-out; SL114 the audit view,
 * which shows the actor of a change. SL088 adds the password preflight and its online layer,
 * rendered with {@code {{HIBP_ENABLED}}=true}.
 * SL104 adds the restriction annotation, whose Javadoc states the meaning of an empty role list.
 * SC118 adds the credentials record and the stored account, whose {@code toString()} masks the
 * password or the password hash (CWE-532): a template without the override would teach the leak
 * to every rendered application.
 */
@DisplayName("SB31 — skill templates render to the demo source")
class SkillTemplateParityTest {

  private static final Path SOURCES = Path.of("src", "main", "java", "eu", "jsentinel", "jcustos",
      "demo", "skill", "vaadin");

  @ParameterizedTest(name = "{0} = {1}")
  @CsvSource({
      "jcustos-vaadin/references/Credentials.java.tmpl, security/model/Credentials.java",
      "jcustos-vaadin-persistence/references/StoredUser.java.tmpl, security/model/StoredUser.java",
      "jcustos-vaadin/references/AuthorizationService.java.tmpl, security/services/MyAuthorizationService.java",
      "jcustos-vaadin/references/RoleAccessEvaluator.java.tmpl, security/roles/RoleAccessEvaluator.java",
      "jcustos-vaadin/references/VisibleFor.java.tmpl, security/roles/VisibleFor.java",
      "jcustos-vaadin-hardening/references/AdminRolesView.java.tmpl, views/admin/AdminRolesView.java",
      "jcustos-vaadin/references/AuthenticationService.java.tmpl, security/services/MyAuthenticationService.java",
      "jcustos-vaadin-persistence/references/PersistentUserDirectory.java.tmpl, security/model/PersistentUserDirectory.java",
      "jcustos-vaadin-persistence/references/MyLoginView.java.tmpl, views/MyLoginView.java",
      "jcustos-vaadin/references/UserDirectory.java.tmpl, security/model/UserDirectory.java",
      "jcustos-vaadin/references/UserDirectoryError.java.tmpl, security/model/UserDirectoryError.java",
      "jcustos-vaadin-persistence/references/InMemoryUserDirectoryPersistence.java.tmpl, security/model/InMemoryUserDirectoryPersistence.java",
      "jcustos-vaadin-persistence/references/AdministratorAccountStoreImpl.java.tmpl, security/bootstrap/AdministratorAccountStoreImpl.java",
      "jcustos-vaadin/references/SessionInventory.java.tmpl, security/services/SessionInventory.java",
      "jcustos-vaadin/references/MainLayout.java.tmpl, views/MainLayout.java",
      "jcustos-vaadin/references/AuditView.java.tmpl, views/admin/AuditView.java",
      "jcustos-vaadin-hardening/references/PasswordPreflight.java.tmpl, security/services/PasswordPreflight.java",
      "jcustos-vaadin-hardening/references/HibpPreflight.java.tmpl, security/services/HibpPreflight.java"
  })
  void templateRendersToTheDemoSource(String template, String source) throws IOException {
    String rendered = Files.readString(skillsDirectory().resolve(template))
        .replace("{{BASE_PACKAGE}}", "eu.jsentinel.jcustos.demo.skill.vaadin")
        .replace("{{SUBJECT_TYPE}}", "User")
        .replace("{{SUBJECT_PREFIX}}", "My")
        .replace("{{LOGIN_ROUTE}}", "login")
        .replace("{{ADMIN_USERNAME}}", "admin")
        .replace("{{ADMIN_PASSWORD}}", "admin")
        .replace("{{USER_USERNAME}}", "user")
        .replace("{{USER_PASSWORD}}", "user")
        .replace("{{APP_TITLE}}", "jCustos Vaadin Demo")
        .replace("{{BOOTSTRAP_PROFILE}}", "developmentDefaults")
        .replace("{{STORAGE_DIR}}", "./data/jcustos-vaadin-persistence")
        .replace("{{HIBP_ENABLED}}", "true");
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
