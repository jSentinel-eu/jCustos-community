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

import javax.tools.JavaFileObject;
import java.util.ArrayList;
import java.util.List;

import static com.google.testing.compile.CompilationSubject.assertThat;

/**
 * SB14 (CWE-862): a consumer-defined restriction declared {@code @Repeatable} and
 * written twice is stored by the compiler as one container annotation. The processor
 * read {@code getAnnotationMirrors()}, saw only the container and neither counted the
 * restrictions nor reported them, while the run-time scanner refused them as well as it
 * could - not at all before 00.84.30. Every element of a container now counts, so the
 * repeated form fails the build with {@code processing/multiple-security-annotations},
 * on the element and on a composed annotation type.
 */
@DisplayName("SecuredAnnotationProcessor - repeated restriction annotations (SB14)")
class SecuredRepeatedRestrictionProcessorTest {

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

  private static final JavaFileObject VAULT_AUDITOR = JavaFileObjects.forSourceLines(
      "demo.VaultAuditor",
      "package demo;",
      "import java.lang.annotation.Retention;",
      "import java.lang.annotation.RetentionPolicy;",
      "@Retention(RetentionPolicy.RUNTIME)",
      "@Scope(\"vault:open\")",
      "@Scope(\"vault:audit\")",
      "public @interface VaultAuditor { }");

  private static final JavaFileObject DEEP_AUDITOR = JavaFileObjects.forSourceLines(
      "demo.DeepAuditor",
      "package demo;",
      "import java.lang.annotation.Retention;",
      "import java.lang.annotation.RetentionPolicy;",
      "@Retention(RetentionPolicy.RUNTIME)",
      "@VaultAuditor",
      "public @interface DeepAuditor { }");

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

  private Compilation compile(JavaFileObject service) {
    List<JavaFileObject> sources = new ArrayList<>(List.of(
        SCOPE, SCOPES, SCOPE_EVALUATOR, VAULT_AUDITOR, DEEP_AUDITOR, LABEL, LABELS));
    sources.add(service);
    return Compiler.javac()
        .withProcessors(new SecuredAnnotationProcessor())
        .compile(sources);
  }

  private static JavaFileObject service(String name, String... lines) {
    List<String> source = new ArrayList<>(List.of(
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;"));
    source.addAll(List.of(lines));
    return JavaFileObjects.forSourceLines("demo." + name, source.toArray(String[]::new));
  }

  @Test
  @DisplayName("one @Scope on a method compiles and is guarded")
  void singleScope_compiles() {
    Compilation result = compile(service("OneScopeService",
        "@Secured public class OneScopeService {",
        "  @Scope(\"vault:open\") public String one() { return \"one\"; }",
        "}"));

    assertThat(result).succeeded();
    assertThat(result).generatedSourceFile("demo.OneScopeServiceSecured")
        .contentsAsUtf8String().contains("JCustosEnforcer.enforce(");
  }

  @Test
  @DisplayName("two @Scope on a method fail with processing/multiple-security-annotations")
  void repeatedScopeOnMethod_rejected() {
    Compilation result = compile(service("TwoScopeService",
        "@Secured public class TwoScopeService {",
        "  @Scope(\"vault:open\") @Scope(\"vault:audit\") public String two() { return \"two\"; }",
        "}"));

    assertThat(result).failed();
    assertThat(result).hadErrorContaining("processing/multiple-security-annotations: two carries 2");
    assertThat(result).hadErrorContaining("[in container @Scopes]");
  }

  @Test
  @DisplayName("two @Scope on the class fail with processing/multiple-security-annotations")
  void repeatedScopeOnClass_rejected() {
    Compilation result = compile(service("TwoScopeClass",
        "@Secured @Scope(\"vault:open\") @Scope(\"vault:audit\")",
        "public class TwoScopeClass {",
        "  public String open() { return \"open\"; }",
        "}"));

    assertThat(result).failed();
    assertThat(result).hadErrorContaining("processing/multiple-security-annotations: TwoScopeClass carries 2");
  }

  @Test
  @DisplayName("a hand-written container with one @Scope is refused as well")
  void explicitContainer_rejected() {
    Compilation result = compile(service("ExplicitContainerService",
        "@Secured public class ExplicitContainerService {",
        "  @Scopes({@Scope(\"vault:open\")}) public String explicit() { return \"e\"; }",
        "}"));

    assertThat(result).failed();
    assertThat(result).hadErrorContaining("processing/multiple-security-annotations: explicit carries @Scope");
  }

  @Test
  @DisplayName("an empty hand-written container is refused, not taken for no restriction")
  void emptyContainer_rejected() {
    Compilation result = compile(service("EmptyContainerService",
        "@Secured public class EmptyContainerService {",
        "  @Scopes({}) public String empty() { return \"e\"; }",
        "}"));

    assertThat(result).failed();
    assertThat(result).hadErrorContaining("processing/multiple-security-annotations: empty carries @Scope");
  }

  @Test
  @DisplayName("a composed annotation carrying @Scope twice fails with processing/multiple-security-annotations")
  void composedRepeatedScope_rejected() {
    Compilation result = compile(service("AuditorService",
        "@Secured public class AuditorService {",
        "  @VaultAuditor public String audit() { return \"audit\"; }",
        "}"));

    assertThat(result).failed();
    assertThat(result).hadErrorContaining("processing/multiple-security-annotations: audit carries 2");
    assertThat(result).hadErrorContaining("@VaultAuditor (composed of @Scope)");
  }

  @Test
  @DisplayName("an annotation composing that composed type fails with the nested-composition error")
  void deeperComposition_rejected() {
    Compilation result = compile(service("DeepAuditorService",
        "@Secured public class DeepAuditorService {",
        "  @DeepAuditor public String deep() { return \"deep\"; }",
        "}"));

    assertThat(result).failed();
    assertThat(result).hadErrorContaining("processing/nested-composed-security-annotation");
  }

  @Test
  @DisplayName("a repeated method without a wrapper override is unenforceable, not unrestricted")
  void repeatedScopeOnSkippedMethod_rejected() {
    Compilation result = compile(service("FinalScopeService",
        "@Secured public class FinalScopeService {",
        "  @Scope(\"a\") @Scope(\"b\") public final String locked() { return \"x\"; }",
        "  public String op() { return \"op\"; }",
        "}"));

    assertThat(result).failed();
    assertThat(result).hadErrorContaining("processing/unenforceable-security-annotation");
  }

  @Test
  @DisplayName("counter-check: a repeatable annotation without a restriction binding changes nothing")
  void repeatedNonRestriction_ignored() {
    Compilation result = compile(service("LabelledService",
        "@Secured public class LabelledService {",
        "  @Label(\"x\") @Label(\"y\") @Scope(\"vault:open\") public String scoped() { return \"s\"; }",
        "  @Label(\"x\") @Label(\"y\") public String open() { return \"o\"; }",
        "}"));

    assertThat(result).succeeded();
  }
}
