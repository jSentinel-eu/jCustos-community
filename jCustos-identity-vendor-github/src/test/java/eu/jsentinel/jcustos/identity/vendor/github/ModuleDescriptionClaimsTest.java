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
package eu.jsentinel.jcustos.identity.vendor.github;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.w3c.dom.Document;
import org.w3c.dom.Node;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL195 (CWE-1059, CWE-684): the published descriptions of the vendor and adapter modules
 * promise only what the code does. The {@code <description>} of a POM is what Maven Central,
 * repo.jsentinel.eu and the IDEs show for an artefact; until 00.86.00 five vendor modules and
 * two adapter modules advertised identity checks no class of theirs performs - strict
 * {@code email_verified}, a PKCE requirement, multi-tenant issuer handling, an
 * {@code okta:*} filter, account-audience tolerance, GitHub {@code login} as a subject source,
 * an {@code OidcAuthenticated} evaluator, a login-listener integration.
 *
 * <p>The guard parses the real {@code pom.xml} files with the JDK XML parser and reads the
 * real sources under {@code src/main/java}. A claim term in a description passes only when it
 * is worded as a negation ("does not check email_verified") or when a main source of the
 * module (comments removed) carries the evidence of the claim. Type names in the description
 * and in the POM comments must name types that exist in the module, in {@code jCustos-core} or
 * in {@code jCustos-dx}.
 * The test lives in this module because it is one of the eight; it reads the others as
 * siblings, like {@code UnwiredCredentialSpiDocumentationTest} reads the docs.</p>
 */
@DisplayName("SL195 - the module descriptions of the vendor and adapter modules promise only what the code does")
class ModuleDescriptionClaimsTest {

  private static final Path ROOT = Path.of("..");
  private static final List<String> MODULES = List.of(
      "jCustos-identity-vendor-auth0", "jCustos-identity-vendor-entra",
      "jCustos-identity-vendor-github", "jCustos-identity-vendor-google",
      "jCustos-identity-vendor-keycloak", "jCustos-identity-vendor-okta",
      "jCustos-identity-oidc-rest", "jCustos-identity-oidc-vaadin", "jCustos-oauth2");

  /**
   * Claim term (lower case) and the evidence a main source must carry to make it true; an
   * empty evidence means the claim may only ever appear negated.
   */
  private static final Map<String, Optional<Pattern>> CLAIMS = Map.of(
      "email_verified", Optional.of(Pattern.compile("\"email_verified\"")),
      "pkce", Optional.of(Pattern.compile("code_challenge")),
      "multi-tenant issuer", Optional.of(Pattern.compile("\"(common|organizations)\"")),
      "okta:*", Optional.of(Pattern.compile("\"okta:")),
      "audience tolerance", Optional.of(Pattern.compile("\"account\"")),
      "group membership", Optional.of(Pattern.compile("\"groups\"")),
      "as subject source", Optional.empty(),
      "oidcauthenticated evaluator",
      Optional.of(Pattern.compile("AuthorizationEvaluator<OidcAuthenticated>")),
      "login-listener", Optional.of(Pattern.compile("LoginListener")));

  /** A claim is negated when one of these words stands before it in the same clause. */
  private static final Pattern NEGATION =
      Pattern.compile("\\b(not|no|never|without|nor)\\b", Pattern.CASE_INSENSITIVE);
  /** Clause boundaries of a description. */
  private static final Pattern CLAUSE = Pattern.compile("[.;:—]\\s|[.;]$|\\(|\\)");
  /** A type name the guard holds against the sources: a CamelCase name with a known suffix. */
  private static final Pattern TYPE_NAME = Pattern.compile(
      "\\b[A-Z][A-Za-z0-9]*(Handler|View|Cleanup|Guard|Enforcer|Factory|Contributor|Profile|Mapper)\\b");
  private static final Pattern XML_COMMENT = Pattern.compile("<!--(.*?)-->", Pattern.DOTALL);

  @Test
  @DisplayName("no description promises a check that no main source of the module performs")
  void descriptions_promiseNothingTheCodeDoesNotDo() {
    List<String> violations = new ArrayList<>();
    for (String module : MODULES) {
      String source = mainSource(module);
      violations.addAll(violations(module, description(module), source));
    }
    assertEquals(List.of(), violations);
  }

  @Test
  @DisplayName("type names in the descriptions and POM comments name types that exist")
  void namedTypes_exist() throws IOException {
    String core = mainSource("jCustos-core") + mainSource("jCustos-dx");
    List<String> missing = new ArrayList<>();
    for (String module : MODULES) {
      String source = mainSource(module);
      List<String> texts = new ArrayList<>();
      texts.add(description(module));
      Matcher comments = XML_COMMENT.matcher(Files.readString(pom(module), StandardCharsets.UTF_8));
      while (comments.find()) {
        texts.add(comments.group(1));
      }
      for (String text : texts) {
        Matcher type = TYPE_NAME.matcher(text);
        while (type.find()) {
          if (!declares(source, type.group()) && !declares(core, type.group())) {
            missing.add(module + ": " + type.group());
          }
        }
      }
    }
    assertEquals(List.of(), missing);
  }

  /** The descriptions of 00.86.00, each of which the guard must reject. */
  @ParameterizedTest
  @ValueSource(strings = {
      "V00.79 opt-in module: Google vendor profile — hd (hosted domain) claim, email_verified strictness, PKCE requirement.",
      "V00.79 opt-in module: Entra ID (Azure AD) vendor profile — wids / roles / groups mapping, multi-tenant issuer pattern, tid tenant claim.",
      "V00.79 opt-in module: GitHub vendor profile — UserInfo-only strategy (GitHub issues no ID token); login / name / email as subject sources.",
      "V00.79 opt-in module: Keycloak vendor profile — realm_access / resource_access roles, group membership, account-client audience tolerance.",
      "V00.79 opt-in module: Okta vendor profile — groups claim, okta:* claim filter, org authorization-server pattern.",
      "V00.78 opt-in module: REST-side OIDC glue — the RP-initiated logout handler and the OidcAuthenticated evaluator over the V00.77 REST callback machinery.",
      "V00.78 opt-in module: Vaadin-side OIDC glue — the RP-initiated logout route and the OIDC login-listener integration over the V00.77 Vaadin callback machinery."})
  @DisplayName("counter-check: the guard rejects every description of 00.86.00")
  void guard_rejectsTheOldDescriptions(String old) {
    String source = MODULES.stream().filter(module -> !"jCustos-identity-vendor-entra".equals(module)
            && !"jCustos-identity-vendor-okta".equals(module))
        .map(ModuleDescriptionClaimsTest::mainSource).reduce("", String::concat);
    assertFalse(violations("old", old, source).isEmpty(), old);
  }

  @Test
  @DisplayName("counter-check: a negated claim passes, the same claim affirmed fails")
  void negation_isTheOnlyWayToNameAnUnbackedClaim() {
    assertTrue(violations("x", "It does not check email_verified.", "").isEmpty());
    assertTrue(violations("x", "login and name are display names only, never subject sources.", "")
        .isEmpty());
    assertFalse(violations("x", "Strict email_verified check.", "").isEmpty());
    assertTrue(violations("x", "Strict email_verified check.", "x.claim(\"email_verified\")")
        .isEmpty());
  }

  // ── the guard ──

  private static List<String> violations(String module, String description, String source) {
    List<String> violations = new ArrayList<>();
    String normalised = description.replaceAll("\\s+", " ").trim();
    String[] clauses = CLAUSE.split(normalised);
    for (String clause : clauses) {
      String lower = clause.toLowerCase(Locale.ROOT).replace("login / name / email", "login");
      for (Map.Entry<String, Optional<Pattern>> claim : CLAIMS.entrySet()) {
        String term = claim.getKey();
        String probe = "as subject source".equals(term) ? "subject source" : term;
        int at = lower.indexOf(probe);
        if (at < 0) {
          continue;
        }
        boolean negated = NEGATION.matcher(lower.substring(0, at)).find();
        boolean backed = claim.getValue().map(evidence -> evidence.matcher(source).find())
            .orElse(false);
        if (!negated && !backed) {
          violations.add(module + ": '" + term + "' in \"" + clause.trim() + "\"");
        }
      }
    }
    return violations;
  }

  private static boolean declares(String source, String type) {
    return Pattern.compile("\\b(class|interface|record|enum|@interface)\\s+" + type + "\\b")
        .matcher(source).find();
  }

  private static Path pom(String module) {
    Path pom = ROOT.resolve(module).resolve("pom.xml");
    assertTrue(Files.isRegularFile(pom), "missing " + pom.toAbsolutePath());
    return pom;
  }

  private static String description(String module) {
    try {
      DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
      factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
      factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
      Document document = factory.newDocumentBuilder().parse(pom(module).toFile());
      for (Node node = document.getDocumentElement().getFirstChild(); node != null;
           node = node.getNextSibling()) {
        if ("description".equals(node.getNodeName())) {
          return node.getTextContent();
        }
      }
      throw new AssertionError(module + " has no <description>");
    } catch (Exception parse) {
      throw new AssertionError("cannot parse the POM of " + module, parse);
    }
  }

  /** Every main Java source of {@code module}, comments removed. */
  private static String mainSource(String module) {
    Path main = ROOT.resolve(module).resolve("src/main/java");
    if (!Files.isDirectory(main)) {
      return "";
    }
    try (Stream<Path> files = Files.walk(main)) {
      StringBuilder all = new StringBuilder();
      for (Path file : files.filter(path -> path.toString().endsWith(".java")).toList()) {
        all.append(Files.readString(file, StandardCharsets.UTF_8)
                .replaceAll("(?s)/\\*.*?\\*/", " ")
                .replaceAll("(?m)//.*$", " "))
            .append('\n');
      }
      return all.toString();
    } catch (IOException read) {
      throw new UncheckedIOException(read);
    }
  }
}
