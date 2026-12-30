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
package eu.jsentinel.jcustos.processor;

import com.google.testing.compile.Compilation;
import com.google.testing.compile.Compiler;
import com.google.testing.compile.JavaFileObjects;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.tools.Diagnostic;
import javax.tools.JavaFileObject;
import javax.tools.StandardLocation;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import static com.google.testing.compile.CompilationSubject.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * PIT V00.87.00: details of the diagnostics and decisions of {@link SecuredAnnotationProcessor}
 * that the other processor tests reach without pinning - the full cause of a wrapper whose name
 * a foreign type holds, also one that carries the proxybuilder marker of another processor
 * (SB44); the hint on a repeated restriction in {@code processing/multiple-security-annotations}
 * (SB14); a restriction the run-time scanner cannot see does not count as a second security
 * annotation (SB43); and a repeatable annotation that is no restriction is neither a restriction
 * nor a composed one, directly or one level down, nor is an empty container of it an empty
 * restriction container (SB14). The real processor through compile-testing;
 * no mocks.
 */
@DisplayName("SecuredAnnotationProcessor - diagnostic details (PIT V00.87.00)")
class SecuredProcessorDiagnosticDetailsTest {

  private static final String MULTIPLE = "processing/multiple-security-annotations";
  private static final String INDEX_PATH = "META-INF/jcustos/generated-wrappers.idx";
  private static final String VERSION = SecuredAnnotationProcessor.proxyBuilderVersion();

  private static final JavaFileObject SCOPE = JavaFileObjects.forSourceLines(
      "demo.Scope",
      "package demo;",
      "import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;",
      "import java.lang.annotation.Repeatable;",
      "import java.lang.annotation.Retention;",
      "import java.lang.annotation.RetentionPolicy;",
      "@Retention(RetentionPolicy.RUNTIME)",
      "@Repeatable(Scopes.class)",
      "@JCustosAnnotation(ScopeEvaluator.class)",
      "public @interface Scope { String value(); }");

  private static final JavaFileObject SCOPES = JavaFileObjects.forSourceLines(
      "demo.Scopes",
      "package demo;",
      "import java.lang.annotation.Retention;",
      "import java.lang.annotation.RetentionPolicy;",
      "@Retention(RetentionPolicy.RUNTIME)",
      "public @interface Scopes { Scope[] value(); }");

  private static final JavaFileObject SCOPE_EVALUATOR = JavaFileObjects.forSourceLines(
      "demo.ScopeEvaluator",
      "package demo;",
      "import eu.jsentinel.jcustos.authorization.api.AccessEvaluator;",
      "import eu.jsentinel.jcustos.authorization.navigation.AccessContext;",
      "import eu.jsentinel.jcustos.authorization.navigation.AccessDecision;",
      "public class ScopeEvaluator implements AccessEvaluator<Scope> {",
      "  @Override public AccessDecision evaluate(AccessContext context, Scope scope) {",
      "    return AccessDecision.granted();",
      "  }",
      "}");

  private static final JavaFileObject UNRETAINED_EVALUATOR = JavaFileObjects.forSourceLines(
      "demo.UnretainedEvaluator",
      "package demo;",
      "import eu.jsentinel.jcustos.authorization.api.AccessEvaluator;",
      "import eu.jsentinel.jcustos.authorization.navigation.AccessContext;",
      "import eu.jsentinel.jcustos.authorization.navigation.AccessDecision;",
      "public class UnretainedEvaluator implements AccessEvaluator<Unretained> {",
      "  @Override public AccessDecision evaluate(AccessContext context, Unretained annotation) {",
      "    return AccessDecision.granted();",
      "  }",
      "}");

  /** A restriction without {@code @Retention}: CLASS retention, invisible at run time. */
  private static final JavaFileObject UNRETAINED = JavaFileObjects.forSourceLines(
      "demo.Unretained",
      "package demo;",
      "import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;",
      "@JCustosAnnotation(UnretainedEvaluator.class)",
      "public @interface Unretained { }");

  private static final JavaFileObject LABEL = JavaFileObjects.forSourceLines(
      "demo.Label",
      "package demo;",
      "import java.lang.annotation.Repeatable;",
      "import java.lang.annotation.Retention;",
      "import java.lang.annotation.RetentionPolicy;",
      "@Retention(RetentionPolicy.RUNTIME)",
      "@Repeatable(Labels.class)",
      "public @interface Label { String value(); }");

  private static final JavaFileObject LABELS = JavaFileObjects.forSourceLines(
      "demo.Labels",
      "package demo;",
      "import java.lang.annotation.Retention;",
      "import java.lang.annotation.RetentionPolicy;",
      "@Retention(RetentionPolicy.RUNTIME)",
      "public @interface Labels { Label[] value(); }");

  /** An annotation type that carries a repeated, unrestricted {@code @Label}. */
  private static final JavaFileObject MARKED = JavaFileObjects.forSourceLines(
      "demo.Marked",
      "package demo;",
      "import java.lang.annotation.Retention;",
      "import java.lang.annotation.RetentionPolicy;",
      "@Retention(RetentionPolicy.RUNTIME)",
      "@Label(\"first\") @Label(\"second\")",
      "public @interface Marked { }");

  private static final JavaFileObject TAGGED = JavaFileObjects.forSourceLines(
      "demo.Tagged",
      "package demo;",
      "import java.lang.annotation.Retention;",
      "import java.lang.annotation.RetentionPolicy;",
      "@Retention(RetentionPolicy.RUNTIME)",
      "@Marked",
      "public @interface Tagged { }");

  private static final JavaFileObject VAULT = JavaFileObjects.forSourceLines(
      "demo.Vault",
      "package demo;",
      "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
      "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
      "@Secured public class Vault {",
      "  @RequiresRole(\"ADMIN\") public String open() { return \"VAULT OPEN\"; }",
      "}");

  private static Compilation compile(JavaFileObject... sources) {
    List<JavaFileObject> all = new ArrayList<>(List.of(
        SCOPE, SCOPES, SCOPE_EVALUATOR, UNRETAINED, UNRETAINED_EVALUATOR,
        LABEL, LABELS, MARKED, TAGGED));
    all.addAll(List.of(sources));
    return Compiler.javac().withProcessors(new SecuredAnnotationProcessor()).compile(all);
  }

  private static JavaFileObject service(String name, String... lines) {
    List<String> source = new ArrayList<>(List.of(
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;"));
    source.addAll(List.of(lines));
    return JavaFileObjects.forSourceLines("demo." + name, source.toArray(String[]::new));
  }

  private static List<String> errors(Compilation compilation) {
    return compilation.diagnostics().stream()
        .filter(d -> d.getKind() == Diagnostic.Kind.ERROR)
        .map(d -> d.getMessage(Locale.ROOT))
        .toList();
  }

  private static List<String> indexRows(Compilation compilation) throws IOException {
    JavaFileObject index = compilation.generatedFile(StandardLocation.CLASS_OUTPUT, INDEX_PATH)
        .orElseThrow(() -> new AssertionError("expected " + INDEX_PATH));
    try (InputStream in = index.openInputStream()) {
      return new String(in.readAllBytes(), StandardCharsets.UTF_8).lines()
          .filter(line -> !line.isBlank() && !line.startsWith("#"))
          .toList();
    }
  }

  private static String nameConflictCause(String wrapper, String source) {
    return "processing/wrapper-not-written: the wrapper " + wrapper + " for @Secured " + source
        + " could not be generated (a type of that name already exists in this compilation, and "
        + "it is not a wrapper jCustos-processor generated for " + source + ")";
  }

  @Test
  @DisplayName("a hand-written type of the wrapper's name is named as such, before any write")
  void handWrittenNamesake_isNamedInTheCause() {
    JavaFileObject byHand = JavaFileObjects.forSourceLines(
        "demo.VaultSecured",
        "package demo;",
        "public class VaultSecured extends Vault { }");

    Compilation result = compile(VAULT, byHand);

    assertThat(result).failed();
    assertThat(result).hadErrorContaining(nameConflictCause("demo.VaultSecured", "demo.Vault"));
  }

  @Test
  @DisplayName("the proxybuilder marker of another processor does not make a namesake a wrapper of ours")
  void namesakeWithAForeignMarker_isNotTakenForOurWrapper() {
    JavaFileObject foreign = JavaFileObjects.forSourceLines(
        "demo.VaultSecured",
        "package demo;",
        "import com.svenruppert.proxybuilder.annotations.GeneratedByProxyBuilder;",
        "@GeneratedByProxyBuilder(processor = \"demo.OtherGenerator\",",
        "    sourceClass = \"demo.Vault\")",
        "public class VaultSecured extends Vault { }");

    Compilation result = compile(VAULT, foreign);

    assertThat(result).failed();
    assertThat(result).hadErrorContaining(nameConflictCause("demo.VaultSecured", "demo.Vault"));
  }

  @Test
  @DisplayName("two @Scope on a method name the array attribute of a @Repeatable restriction")
  void repeatedRestriction_carriesTheRepeatableHint() {
    Compilation result = compile(service("TwoScopes",
        "@Secured public class TwoScopes {",
        "  @Scope(\"vault:open\") @Scope(\"vault:audit\") public String two() { return \"two\"; }",
        "}"));

    assertThat(result).failed();
    assertThat(result).hadErrorContaining(MULTIPLE + ": two carries 2");
    assertThat(result).hadErrorContaining(
        "; a @Repeatable restriction takes several values in one array attribute.");
  }

  @Test
  @DisplayName("a restriction that is not retained at run time is no second security annotation")
  void unretainedRestriction_isNoSecondSecurityAnnotation() {
    Compilation result = compile(service("HalfVisible",
        "@Secured public class HalfVisible {",
        "  @Scope(\"vault:open\") @Unretained public String open() { return \"open\"; }",
        "}"));

    assertThat(result).failed();
    assertThat(result).hadErrorContaining("processing/restriction-not-runtime-retained");
    assertTrue(errors(result).stream().noneMatch(message -> message.contains(MULTIPLE)),
        errors(result).toString());
  }

  @Test
  @DisplayName("a repeated @Label on a method is no restriction: the build succeeds, the method is not guarded")
  void repeatedUnrestrictedAnnotation_isNoRestriction() throws IOException {
    Compilation result = compile(service("Labelled",
        "@Secured public class Labelled {",
        "  protected Labelled() { }",
        "  @Label(\"a\") @Label(\"b\") public String labelled() { return \"labelled\"; }",
        "  @Scope(\"vault:open\") public String guarded() { return \"guarded\"; }",
        "}"));

    assertThat(result).succeededWithoutWarnings();
    assertEquals(List.of("demo.Labelled:demo.LabelledSecured:proxybuilder:" + VERSION
        + ":guarded:secured"), indexRows(result));
  }

  @Test
  @DisplayName("an annotation whose type carries a repeated @Label composes no restriction")
  void repeatedUnrestrictedMetaAnnotation_composesNoRestriction() throws IOException {
    Compilation result = compile(service("Tagging",
        "@Secured public class Tagging {",
        "  protected Tagging() { }",
        "  @Tagged public String tagged() { return \"tagged\"; }",
        "  @Scope(\"vault:open\") public String guarded() { return \"guarded\"; }",
        "}"));

    assertThat(result).succeededWithoutWarnings();
    assertEquals(List.of("demo.Tagging:demo.TaggingSecured:proxybuilder:" + VERSION
        + ":guarded:secured"), indexRows(result));
  }

  @Test
  @DisplayName("an empty container of an unrestricted annotation is no empty restriction container")
  void emptyUnrestrictedContainer_isNoRestriction() throws IOException {
    Compilation result = compile(service("EmptyLabels",
        "@Secured public class EmptyLabels {",
        "  protected EmptyLabels() { }",
        "  @Labels({}) public String unlabelled() { return \"unlabelled\"; }",
        "  @Scope(\"vault:open\") public String guarded() { return \"guarded\"; }",
        "}"));

    assertThat(result).succeededWithoutWarnings();
    assertEquals(List.of("demo.EmptyLabels:demo.EmptyLabelsSecured:proxybuilder:" + VERSION
        + ":guarded:secured"), indexRows(result));
  }
}
