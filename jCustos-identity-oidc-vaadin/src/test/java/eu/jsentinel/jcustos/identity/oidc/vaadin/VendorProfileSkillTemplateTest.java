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
package eu.jsentinel.jcustos.identity.oidc.vaadin;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC070 / SC072: the {@code jcustos-vaadin-oidc} skill renders the vendor profile through the
 * slot {@code {{VENDOR_PROFILE_EXPR}}}. For Auth0 the rendered {@code OidcClients} and
 * {@code OidcBootstrapExtension} build the profile with the application's own roles namespace
 * ({@code Auth0Profile.forNamespace}) and never use {@code Auth0Profile.INSTANCE}, whose shared
 * namespace lets two jCustos applications of one tenant read each other's roles; for a GitHub
 * Enterprise Server they use {@code GitHubProfile.forHost}. The templates are rendered with fixed
 * slots and compiled against this module's real class path. Up to 00.86.00 both templates
 * rendered {@code {{VENDOR_PROFILE}}.INSTANCE} for every vendor.
 */
@DisplayName("SC070 / SC072 - the OIDC skill renders an own Auth0 namespace and a GitHub host")
class VendorProfileSkillTemplateTest {

  private static final Path SKILLS = Path.of("docs", "skills", "claude");
  private static final String SKILL = "jcustos-vaadin-oidc";
  private static final String BASE_PACKAGE = "com.acme.sc070";
  private static final String AUTH0_NAMESPACE = "https://app-b.example/roles";
  private static final String AUTH0_EXPR = "Auth0Profile.forNamespace(URI.create(\""
      + AUTH0_NAMESPACE + "\")).fold(p -> p, reason -> { throw new IllegalStateException(reason); })";

  @Test
  @DisplayName("Auth0: the configured namespace is rendered, Auth0Profile.INSTANCE nowhere, and it compiles")
  void auth0RendersOwnNamespace(@TempDir Path out) throws IOException {
    Map<Path, String> rendered = renderAndCompile(out, "auth0", "Auth0Profile", AUTH0_EXPR);
    for (String text : rendered.values()) {
      assertFalse(text.contains("Auth0Profile.INSTANCE"), "no shared default namespace");
    }
    assertTrue(rendered.get(oidcClients(out)).contains(AUTH0_NAMESPACE));
    assertTrue(rendered.get(bootstrapExtension(out)).contains(AUTH0_NAMESPACE),
        "the recorded profile matches the wired one");
  }

  @Test
  @DisplayName("GitHub Enterprise Server: forHost is rendered and compiles")
  void gitHubEnterpriseServerRendersHost(@TempDir Path out) throws IOException {
    Map<Path, String> rendered = renderAndCompile(out, "github", "GitHubProfile",
        "GitHubProfile.forHost(\"ghes.corp.example\")");
    assertTrue(rendered.get(oidcClients(out)).contains("GitHubProfile.forHost(\"ghes.corp.example\")"));
    assertFalse(rendered.get(oidcClients(out)).contains("GitHubProfile.INSTANCE"));
  }

  @Test
  @DisplayName("other vendors keep XProfile.INSTANCE")
  void otherVendorsKeepInstance(@TempDir Path out) throws IOException {
    Map<Path, String> rendered = renderAndCompile(out, "keycloak", "KeycloakProfile",
        "KeycloakProfile.INSTANCE");
    assertTrue(rendered.get(oidcClients(out)).contains("KeycloakProfile.INSTANCE"));
    assertTrue(rendered.get(bootstrapExtension(out)).contains(".vendor(KeycloakProfile.INSTANCE)"));
  }

  private static Path oidcClients(Path out) {
    return out.resolve("src").resolve(BASE_PACKAGE.replace('.', '/'))
        .resolve("security/oidc/OidcClients.java");
  }

  private static Path bootstrapExtension(Path out) {
    return out.resolve("src").resolve(BASE_PACKAGE.replace('.', '/'))
        .resolve("security/bootstrap/OidcBootstrapExtension.java");
  }

  private static Path skillsRoot() {
    for (Path dir = Path.of("").toAbsolutePath(); dir != null; dir = dir.getParent()) {
      Path candidate = dir.resolve(SKILLS);
      if (Files.isDirectory(candidate.resolve(SKILL))) {
        return candidate;
      }
    }
    return Assumptions.abort("the skill sources are not part of this source tree: " + SKILLS);
  }

  private static Map<String, String> slots(String vendor, String profile, String expression) {
    Map<String, String> slots = new LinkedHashMap<>();
    slots.put("BASE_PACKAGE", BASE_PACKAGE);
    slots.put("BASE_PATH", BASE_PACKAGE.replace('.', '/'));
    slots.put("VENDOR", vendor);
    slots.put("VENDOR_PROFILE", profile);
    slots.put("VENDOR_PROFILE_PKG", "eu.jsentinel.jcustos.identity.vendor." + vendor);
    slots.put("VENDOR_PROFILE_EXPR", expression);
    slots.put("ISSUER", "https://login.example.com/");
    slots.put("CLIENT_ID", "my-vaadin-rp");
    slots.put("CLIENT_AUTH", "public");
    slots.put("APP_PREFIX", "sc070");
    slots.put("REDIRECT_URI", "https://app-b.example/oauth2/callback");
    slots.put("POST_LOGOUT_URI", "https://app-b.example/");
    slots.put("SCOPES", "\"openid\", \"profile\", \"email\"");
    return slots;
  }

  private static String render(Path template, Map<String, String> slots) throws IOException {
    String text = Files.readString(template);
    for (Map.Entry<String, String> slot : slots.entrySet()) {
      text = text.replace("{{" + slot.getKey() + "}}", slot.getValue());
    }
    Matcher left = Pattern.compile("\\{\\{[A-Z_0-9]+}}").matcher(text);
    assertFalse(left.find(), () -> template.getFileName() + " has an unknown slot " + left.group());
    return text;
  }

  private static Map<Path, String> renderAndCompile(Path out, String vendor, String profile,
                                                    String expression) throws IOException {
    Path references = skillsRoot().resolve(SKILL).resolve("references");
    Map<String, String> slots = slots(vendor, profile, expression);
    Path classes = out.resolve("classes");
    Files.createDirectories(oidcClients(out).getParent());
    Files.createDirectories(bootstrapExtension(out).getParent());
    Files.createDirectories(classes);
    Map<Path, String> files = Map.of(
        oidcClients(out), "OidcClients.java.tmpl",
        oidcClients(out).resolveSibling("OidcClientAuth.java"), "OidcClientAuth.public.java.tmpl",
        bootstrapExtension(out).resolveSibling("BootstrapExtension.java"),
        "BootstrapExtension.java.tmpl",
        bootstrapExtension(out), "OidcBootstrapExtension.java.tmpl");
    Map<Path, String> rendered = new LinkedHashMap<>();
    for (Map.Entry<Path, String> file : files.entrySet()) {
      String text = render(references.resolve(file.getValue()), slots);
      Files.writeString(file.getKey(), text);
      rendered.put(file.getKey(), text);
    }
    JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
    assertTrue(compiler != null, "a JDK with javax.tools is required");
    DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
    try (StandardJavaFileManager fileManager = compiler.getStandardFileManager(diagnostics, null,
        StandardCharsets.UTF_8)) {
      List<String> options = List.of("-classpath", System.getProperty("java.class.path"),
          "-d", classes.toString(), "-proc:none");
      boolean compiled = compiler.getTask(null, fileManager, diagnostics, options, null,
          fileManager.getJavaFileObjectsFromPaths(rendered.keySet())).call();
      String errors = diagnostics.getDiagnostics().stream()
          .filter(d -> d.getKind() == Diagnostic.Kind.ERROR)
          .map(Object::toString)
          .reduce("", (a, b) -> a + "\n" + b);
      assertTrue(compiled, "the rendered templates must compile:" + errors);
    }
    return rendered;
  }
}
