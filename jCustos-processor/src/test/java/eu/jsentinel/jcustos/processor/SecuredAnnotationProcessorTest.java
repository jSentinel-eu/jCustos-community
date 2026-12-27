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
import java.util.List;
import java.util.Locale;

import static com.google.testing.compile.CompilationSubject.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;

@DisplayName("SecuredAnnotationProcessor — generated wrapper sources")
class SecuredAnnotationProcessorTest {

  private Compilation compile(JavaFileObject... sources) {
    return Compiler.javac()
        .withProcessors(new SecuredAnnotationProcessor())
        .compile(sources);
  }

  /**
   * SL118: the {@code @Secured} fixtures of this class keep their public constructors, which
   * since 00.87.00 is the warning {@code processing/source-class-instantiable}; that warning has
   * its own test ({@code SecuredSourceClassInstantiableTest}). Every other warning still fails.
   */
  private static void assertSucceededWithoutOtherWarnings(Compilation result) {
    assertThat(result).succeeded();
    assertEquals(List.of(), warningsOtherThanSourceClassInstantiable(result),
        result.warnings().toString());
  }

  private static List<String> warningsOtherThanSourceClassInstantiable(Compilation result) {
    return result.warnings().stream()
        .map((Diagnostic<? extends JavaFileObject> d) -> d.getMessage(Locale.ROOT))
        .filter(m -> !m.startsWith(SecuredAnnotationProcessor.DIAG_SOURCE_CLASS_INSTANTIABLE))
        .toList();
  }

  // ── positive cases ───────────────────────────────────────────────

  @Test
  @DisplayName("SB13: @RequiresPermission(\"doc:delete\") generates enforce(Method, Class) + super-call")
  void singlePermissionGeneratesEnforcerCall() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.DocService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;",
        "",
        "@Secured",
        "public class DocService {",
        "    @RequiresPermission(\"doc:delete\")",
        "    public void delete(final String id) {}",
        "}");

    Compilation result = compile(source);

    assertSucceededWithoutOtherWarnings(result);
    String generated = generatedFileContent(result, "demo.DocServiceSecured");
    String body = methodBody(generated, "public void delete(");
    assertGenericGuardOnly(body, "DocService");
    assertBefore(body, "JCustosEnforcer.enforce(", "super.delete(id)");
    assertContains(generated,
        "private static final Method JCUSTOS_GUARD_METHOD_0 = "
            + "jcustosGuardMethod(\"delete\", String.class);");
  }

  @Test
  @DisplayName("SB13: @RequiresPermission with multiple values generates enforce(Method, Class)")
  void multiPermissionGeneratesRequireAllPermissions() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.ReportService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;",
        "",
        "@Secured",
        "public class ReportService {",
        "    @RequiresPermission({\"report:read\", \"report:export\"})",
        "    public void export() {}",
        "}");

    Compilation result = compile(source);

    assertThat(result).succeeded();
    assertGenericGuardOnly(methodBody(generatedFileContent(result, "demo.ReportServiceSecured"),
        "public void export("), "ReportService");
  }

  @Test
  @DisplayName("SB13: @RequiresAnyPermission generates enforce(Method, Class)")
  void anyPermissionGenerated() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.AnyService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresAnyPermission;",
        "",
        "@Secured",
        "public class AnyService {",
        "    @RequiresAnyPermission({\"a\", \"b\"})",
        "    public void touch() {}",
        "}");

    Compilation result = compile(source);

    assertThat(result).succeeded();
    assertGenericGuardOnly(methodBody(generatedFileContent(result, "demo.AnyServiceSecured"),
        "public void touch("), "AnyService");
  }

  @Test
  @DisplayName("SB13: @RequiresAllPermissions generates enforce(Method, Class)")
  void allPermissionsGenerated() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.AllService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresAllPermissions;",
        "",
        "@Secured",
        "public class AllService {",
        "    @RequiresAllPermissions({\"x\", \"y\"})",
        "    public void touch() {}",
        "}");

    Compilation result = compile(source);

    assertThat(result).succeeded();
    assertGenericGuardOnly(methodBody(generatedFileContent(result, "demo.AllServiceSecured"),
        "public void touch("), "AllService");
  }

  @Test
  @DisplayName("SB13: @RequiresRole with a single role generates enforce(Method, Class)")
  void singleRoleGenerated() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.AdminService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
        "",
        "@Secured",
        "public class AdminService {",
        "    @RequiresRole(\"ADMIN\")",
        "    public void cleanup() {}",
        "}");

    Compilation result = compile(source);

    assertThat(result).succeeded();
    assertGenericGuardOnly(methodBody(generatedFileContent(result, "demo.AdminServiceSecured"),
        "public void cleanup("), "AdminService");
  }

  @Test
  @DisplayName("SB13: @RequiresRole with several roles generates enforce(Method, Class)")
  void multiRoleGenerated() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.MultiRoleService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
        "",
        "@Secured",
        "public class MultiRoleService {",
        "    @RequiresRole({\"ADMIN\", \"EDITOR\"})",
        "    public void edit() {}",
        "}");

    Compilation result = compile(source);

    assertThat(result).succeeded();
    assertGenericGuardOnly(methodBody(generatedFileContent(result, "demo.MultiRoleServiceSecured"),
        "public void edit("), "MultiRoleService");
  }

  /**
   * SB11 (CWE-863, CWE-778): {@code @RequiresPolicy} is no longer lowered into
   * {@code requirePolicy(name)}, which evaluated the policy with the operation
   * {@code "invoke"} and published no audit event, but takes the generic
   * {@code enforce(Method, Class)} call {@code SecuredProxy} makes - on the method
   * and on the class alike.
   */
  @Test
  @DisplayName("SB11: @RequiresPolicy on method or class generates enforce(Method, Class), not requirePolicy(name)")
  void policyGenerated() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.PolicyService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresPolicy;",
        "",
        "@Secured",
        "public class PolicyService {",
        "    @RequiresPolicy(\"doc.owner-or-admin\")",
        "    public void edit() {}",
        "}");
    JavaFileObject classLevel = JavaFileObjects.forSourceLines(
        "demo.ClassPolicyService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresPolicy;",
        "",
        "@Secured",
        "@RequiresPolicy(\"doc.owner-or-admin\")",
        "public class ClassPolicyService {",
        "    public void edit() {}",
        "}");

    Compilation result = compile(source, classLevel);

    assertThat(result).succeeded();
    String generated = generatedFileContent(result, "demo.PolicyServiceSecured");
    String editBody = methodBody(generated, "public void edit(");
    assertContains(editBody,
        "JCustosEnforcer.enforce(JCUSTOS_GUARD_METHOD_0, PolicyService.class);");
    assertBefore(editBody, "JCustosEnforcer.enforce(", "super.edit()");

    String generatedForClass = generatedFileContent(result, "demo.ClassPolicyServiceSecured");
    assertContains(methodBody(generatedForClass, "public void edit("),
        "JCustosEnforcer.enforce(JCUSTOS_GUARD_METHOD_0, ClassPolicyService.class);");

    for (String wrapper : List.of(generated, generatedForClass)) {
      if (wrapper.contains("requirePolicy(")) {
        throw new AssertionError("@RequiresPolicy must not be lowered into requirePolicy(..):\n"
            + wrapper);
      }
    }
  }

  @Test
  @DisplayName("JS-SEC-156: an unannotated method gets the generic enforce call, so deny-by-default applies")
  void unannotatedMethodGetsGenericEnforce() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.MixedService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;",
        "",
        "@Secured",
        "public class MixedService {",
        "    @RequiresPermission(\"a\")",
        "    public void guarded() {}",
        "",
        "    public String unguarded(final String input) { return input; }",
        "}");

    Compilation result = compile(source);

    assertSucceededWithoutOtherWarnings(result);
    String generated = generatedFileContent(result, "demo.MixedServiceSecured");

    String unguardedBody = methodBody(generated, "public String unguarded(");
    assertGenericGuardOnly(unguardedBody, "MixedService");
    assertContains(unguardedBody, "return super.unguarded(input);");
    assertBefore(unguardedBody, "JCustosEnforcer.enforce(", "super.unguarded(input)");
    // since SB13 the annotated method has a guard field too, so the index is not fixed
    String field = guardFieldOf(unguardedBody);
    assertContains(generated,
        "private static final Method " + field + " = "
            + "jcustosGuardMethod(\"unguarded\", String.class);");
    assertContains(generated, "return MixedService.class.getMethod(name, parameterTypes);");

    // SB13: the annotated method takes the same generic call - no native lowering any more
    assertGenericGuardOnly(methodBody(generated, "public void guarded("), "MixedService");
  }

  @Test
  @DisplayName("Class-level annotation guards otherwise-unannotated methods")
  void classLevelAnnotationGuardsMethods() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.ClassGuardedService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
        "",
        "@Secured",
        "@RequiresRole(\"ADMIN\")",
        "public class ClassGuardedService {",
        "    public void one() {}",
        "    public void two() {}",
        "}");

    Compilation result = compile(source);

    assertThat(result).succeeded();
    String generated = generatedFileContent(result, "demo.ClassGuardedServiceSecured");
    // SB13: one generic call per method; the run-time scanner falls back to the class
    assertGenericGuardOnly(methodBody(generated, "public void one("), "ClassGuardedService");
    assertGenericGuardOnly(methodBody(generated, "public void two("), "ClassGuardedService");
  }

  @Test
  @DisplayName("Method-level annotation wins over class-level")
  void methodLevelOverridesClassLevel() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.HybridService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
        "",
        "@Secured",
        "@RequiresRole(\"USER\")",
        "public class HybridService {",
        "    @RequiresPermission(\"admin:special\")",
        "    public void elevated() {}",
        "    public void ordinary() {}",
        "}");

    Compilation result = compile(source);

    assertThat(result).succeeded();
    String generated = generatedFileContent(result, "demo.HybridServiceSecured");
    // SB13: both take the generic call; the run-time scanner picks the method-level
    // permission for elevated() and falls back to the class-level role for ordinary() -
    // SecuredWrapperParityTest pins those decisions
    assertGenericGuardOnly(methodBody(generated, "public void elevated("), "HybridService");
    assertGenericGuardOnly(methodBody(generated, "public void ordinary("), "HybridService");
  }

  // ── negative cases (delegated to proxybuilder) ───────────────────

  @Test
  @DisplayName("A method with two security annotations fails with processing/multiple-security-annotations (R031)")
  void multipleSecurityAnnotationsOnMethodRejected() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.DoubleAnnotatedService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
        "",
        "@Secured",
        "public class DoubleAnnotatedService {",
        "    @RequiresPermission(\"doc:delete\")",
        "    @RequiresRole(\"ADMIN\")",
        "    public void delete() {}",
        "}");

    Compilation result = compile(source);

    assertThat(result).failed();
    assertThat(result)
        .hadErrorContaining("processing/multiple-security-annotations");
  }

  @Test
  @DisplayName("A class with two security annotations fails with processing/multiple-security-annotations (R031)")
  void multipleSecurityAnnotationsOnClassRejected() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.DoubleAnnotatedClass",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresAnyPermission;",
        "",
        "@Secured",
        "@RequiresRole(\"ADMIN\")",
        "@RequiresAnyPermission({\"a\", \"b\"})",
        "public class DoubleAnnotatedClass {",
        "    public void op() {}",
        "}");

    Compilation result = compile(source);

    assertThat(result).failed();
    assertThat(result)
        .hadErrorContaining("processing/multiple-security-annotations");
  }

  @Test
  @DisplayName("BL02: @RequiresPermission({}) on a method fails with processing/empty-security-annotation")
  void emptyPermissionArrayOnMethodRejected() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.EmptyPermissionService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;",
        "",
        "@Secured",
        "public class EmptyPermissionService {",
        "    @RequiresPermission({})",
        "    public void delete() {}",
        "}");

    Compilation result = compile(source);

    assertThat(result).failed();
    assertThat(result)
        .hadErrorContaining("processing/empty-security-annotation");
  }

  @Test
  @DisplayName("BL02: @RequiresRole({}) on a class fails with processing/empty-security-annotation")
  void emptyRoleArrayOnClassRejected() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.EmptyRoleClass",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
        "",
        "@Secured",
        "@RequiresRole({})",
        "public class EmptyRoleClass {",
        "    public void op() {}",
        "}");

    Compilation result = compile(source);

    assertThat(result).failed();
    assertThat(result)
        .hadErrorContaining("processing/empty-security-annotation");
  }

  @Test
  @DisplayName("BL02: a blank entry inside @RequiresAnyPermission fails the build")
  void blankPermissionEntryRejected() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.BlankEntryService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresAnyPermission;",
        "",
        "@Secured",
        "public class BlankEntryService {",
        "    @RequiresAnyPermission({\"doc:read\", \" \"})",
        "    public void read() {}",
        "}");

    Compilation result = compile(source);

    assertThat(result).failed();
    assertThat(result)
        .hadErrorContaining("processing/empty-security-annotation");
  }

  @Test
  @DisplayName("BL02: @RequiresPolicy(\"\") fails with processing/empty-security-annotation")
  void blankPolicyRejected() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.BlankPolicyService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresPolicy;",
        "",
        "@Secured",
        "public class BlankPolicyService {",
        "    @RequiresPolicy(\"\")",
        "    public void op() {}",
        "}");

    Compilation result = compile(source);

    assertThat(result).failed();
    assertThat(result)
        .hadErrorContaining("processing/empty-security-annotation");
  }

  @Test
  @DisplayName("@Secured on a final class produces a compile error")
  void finalClassRejected() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.FinalService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "",
        "@Secured",
        "public final class FinalService {",
        "    public void op() {}",
        "}");

    Compilation result = compile(source);

    assertThat(result).failed();
  }

  // ── JS-SEC-156 (CWE-862): generic guard and unenforceable annotations ──

  private static final JavaFileObject OWNER_ONLY = JavaFileObjects.forSourceLines(
      "demo.OwnerOnly",
      "package demo;",
      "import eu.jsentinel.jcustos.authorization.annotations.ProtectedBy;",
      "import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;",
      "import eu.jsentinel.jcustos.authorization.api.AuthorizationEvaluator;",
      "import eu.jsentinel.jcustos.authorization.navigation.AccessContext;",
      "",
      "public final class OwnerOnly implements AuthorizationEvaluator<ProtectedBy> {",
      "    @Override",
      "    public AuthorizationDecision evaluate(AccessContext context, ProtectedBy annotation) {",
      "        return AuthorizationDecision.forbidden(\"always denied\");",
      "    }",
      "}");

  private static final JavaFileObject ADMIN_ONLY = JavaFileObjects.forSourceLines(
      "demo.AdminOnly",
      "package demo;",
      "import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;",
      "import java.lang.annotation.ElementType;",
      "import java.lang.annotation.Retention;",
      "import java.lang.annotation.RetentionPolicy;",
      "import java.lang.annotation.Target;",
      "",
      "@Retention(RetentionPolicy.RUNTIME)",
      "@Target({ElementType.TYPE, ElementType.METHOD})",
      "@JCustosAnnotation(AdminOnlyEvaluator.class)",
      "public @interface AdminOnly { }");

  private static final JavaFileObject ADMIN_ONLY_EVALUATOR = JavaFileObjects.forSourceLines(
      "demo.AdminOnlyEvaluator",
      "package demo;",
      "import eu.jsentinel.jcustos.authorization.api.AccessEvaluator;",
      "import eu.jsentinel.jcustos.authorization.navigation.AccessContext;",
      "import eu.jsentinel.jcustos.authorization.navigation.AccessDecision;",
      "",
      "public final class AdminOnlyEvaluator implements AccessEvaluator<AdminOnly> {",
      "    @Override",
      "    public AccessDecision evaluate(AccessContext context, AdminOnly annotation) {",
      "        return AccessDecision.rerouteToError(SecurityException.class, \"admins only\");",
      "    }",
      "}");

  @Test
  @DisplayName("JS-SEC-156: @ProtectedBy on a method yields an enforcer call instead of a bare super-call")
  void protectedByOnMethodGeneratesEnforcerCall() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.OrderService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.ProtectedBy;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "",
        "@Secured",
        "public class OrderService {",
        "    @ProtectedBy(OwnerOnly.class)",
        "    public void delete(String id, int[] lines, java.util.List<String> tags) {}",
        "}");

    Compilation result = compile(source, OWNER_ONLY);

    assertSucceededWithoutOtherWarnings(result);
    String generated = generatedFileContent(result, "demo.OrderServiceSecured");
    String body = methodBody(generated, "public void delete(");
    assertContains(body, "JCustosEnforcer.enforce(JCUSTOS_GUARD_METHOD_0, OrderService.class);");
    assertBefore(body, "JCustosEnforcer.enforce(", "super.delete(id, lines, tags)");
    // resolved once, with the erased parameter types
    assertContains(generated,
        "private static final Method JCUSTOS_GUARD_METHOD_0 = "
            + "jcustosGuardMethod(\"delete\", String.class, int[].class, List.class);");
    assertContains(generated, "throw new IllegalStateException(");
  }

  @Test
  @DisplayName("JS-SEC-156: a consumer-defined @JCustosAnnotation annotation yields an enforcer call")
  void consumerDefinedAnnotationGeneratesEnforcerCall() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.PurgeService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "",
        "@Secured",
        "public class PurgeService {",
        "    @AdminOnly",
        "    public void purge() {}",
        "}");

    Compilation result = compile(source, ADMIN_ONLY, ADMIN_ONLY_EVALUATOR);

    assertSucceededWithoutOtherWarnings(result);
    String generated = generatedFileContent(result, "demo.PurgeServiceSecured");
    String body = methodBody(generated, "public void purge(");
    assertContains(body, "JCustosEnforcer.enforce(JCUSTOS_GUARD_METHOD_0, PurgeService.class);");
    assertBefore(body, "JCustosEnforcer.enforce(", "super.purge()");
    assertContains(generated,
        "private static final Method JCUSTOS_GUARD_METHOD_0 = jcustosGuardMethod(\"purge\");");
  }

  @Test
  @DisplayName("JS-SEC-156: a class-level @ProtectedBy guards every method through the generic call")
  void classLevelCustomAnnotationGuardsMethods() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.OwnedService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.ProtectedBy;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "",
        "@Secured",
        "@ProtectedBy(OwnerOnly.class)",
        "public class OwnedService {",
        "    public void one() {}",
        "    public void two() {}",
        "}");

    Compilation result = compile(source, OWNER_ONLY);

    assertSucceededWithoutOtherWarnings(result);
    String generated = generatedFileContent(result, "demo.OwnedServiceSecured");
    assertContains(methodBody(generated, "public void one("),
        "JCustosEnforcer.enforce(JCUSTOS_GUARD_METHOD_0, OwnedService.class);");
    assertContains(methodBody(generated, "public void two("),
        "JCustosEnforcer.enforce(JCUSTOS_GUARD_METHOD_1, OwnedService.class);");
  }

  @Test
  @DisplayName("JS-SEC-156: a restriction annotation on a protected method is a compile error")
  void annotatedProtectedMethodRejected() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.IndexService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
        "",
        "@Secured",
        "public class IndexService {",
        "    @RequiresRole(\"ADMIN\")",
        "    protected void rebuildIndex() {}",
        "}");

    Compilation result = compile(source);

    assertThat(result).failed();
    assertThat(result).hadErrorContaining("processing/unenforceable-security-annotation");
    assertThat(result).hadErrorContaining(
        "@RequiresRole on IndexService#rebuildIndex cannot be enforced");
    assertThat(result).hadErrorContaining("the method is protected");
    assertThat(result)
        .hadErrorContaining("processing/unenforceable-security-annotation")
        .inFile(source)
        .onLine(8);
  }

  @Test
  @DisplayName("JS-SEC-154: a composed restriction is guarded generically and is recognised on an unwrapped method")
  void composedRestrictionIsGuardedGenerically() {
    JavaFileObject composed = JavaFileObjects.forSourceLines(
        "demo.Auditors",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
        "import java.lang.annotation.Retention;",
        "import java.lang.annotation.RetentionPolicy;",
        "@Retention(RetentionPolicy.RUNTIME)",
        "@RequiresRole(\"AUDITOR\")",
        "public @interface Auditors { }");
    JavaFileObject service = JavaFileObjects.forSourceLines(
        "demo.LedgerService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;",
        "",
        "@Secured",
        "@RequiresPermission(\"ledger:read\")",
        "public class LedgerService {",
        "    @Auditors",
        "    public void close() {}",
        "}");

    Compilation result = compile(composed, service);

    assertThat(result).succeeded();
    String body = methodBody(generatedFileContent(result, "demo.LedgerServiceSecured"),
        "public void close(");
    // Not the class-level permission: the composed restriction on the method decides.
    assertContains(body, "JCustosEnforcer.enforce(JCUSTOS_GUARD_METHOD_0, LedgerService.class);");
    if (body.contains("requirePermission")) {
      throw new AssertionError("the class-level permission was lowered for close():\n" + body);
    }

    JavaFileObject hidden = JavaFileObjects.forSourceLines(
        "demo.HiddenLedger",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "",
        "@Secured",
        "public class HiddenLedger {",
        "    @Auditors",
        "    protected void close() {}",
        "}");
    Compilation rejected = compile(composed, hidden);
    assertThat(rejected).failed();
    assertThat(rejected).hadErrorContaining(
        "@Auditors (composed of @RequiresRole) on HiddenLedger#close cannot be enforced");
  }

  @Test
  @DisplayName("JS-SEC-156: a restriction annotation on a package-private method is a compile error")
  void annotatedPackagePrivateMethodRejected() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.ExportService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;",
        "",
        "@Secured",
        "public class ExportService {",
        "    @RequiresPermission(\"order:export\")",
        "    void export() {}",
        "}");

    Compilation result = compile(source);

    assertThat(result).failed();
    assertThat(result).hadErrorContaining(
        "processing/unenforceable-security-annotation: @RequiresPermission on "
            + "ExportService#export cannot be enforced");
    assertThat(result).hadErrorContaining("the method is package-private");
  }

  @Test
  @DisplayName("JS-SEC-156: @ProtectedBy and a consumer-defined annotation on non-public methods are compile errors too")
  void customAnnotationsOnNonPublicMethodsRejected() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.HiddenService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.ProtectedBy;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "",
        "@Secured",
        "public class HiddenService {",
        "    @ProtectedBy(OwnerOnly.class)",
        "    protected void delete() {}",
        "    @AdminOnly",
        "    void purge() {}",
        "}");

    Compilation result = compile(source, OWNER_ONLY, ADMIN_ONLY, ADMIN_ONLY_EVALUATOR);

    assertThat(result).failed();
    assertThat(result).hadErrorContaining(
        "@ProtectedBy on HiddenService#delete cannot be enforced");
    assertThat(result).hadErrorContaining(
        "@AdminOnly on HiddenService#purge cannot be enforced");
  }

  @Test
  @DisplayName("JS-SEC-156: restriction annotations on final, static and private methods are named precisely")
  void annotatedFinalStaticPrivateMethodsRejected() {
    String[][] cases = {
        {"public final void op() {}", "the method is final"},
        {"public static void op() {}", "the method is static"},
        {"private void op() {}", "the method is private"},
    };
    for (String[] c : cases) {
      JavaFileObject source = JavaFileObjects.forSourceLines(
          "demo.FixedService",
          "package demo;",
          "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
          "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
          "",
          "@Secured",
          "public class FixedService {",
          "    @RequiresRole(\"ADMIN\")",
          "    " + c[0],
          "}");

      Compilation result = compile(source);

      assertThat(result).failed();
      assertThat(result).hadErrorContaining(
          "processing/unenforceable-security-annotation: @RequiresRole on "
              + "FixedService#op cannot be enforced");
      assertThat(result).hadErrorContaining(c[1]);
    }
  }

  @Test
  @DisplayName("JS-SEC-156: an annotated static method stays an error when proxybuilder only warns about static methods")
  void annotatedStaticMethodRejectedEvenWhenStaticMethodsOnlyWarn() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.StaticService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
        "",
        "@Secured",
        "public class StaticService {",
        "    @RequiresRole(\"ADMIN\")",
        "    public static void reset() {}",
        "    public void op() {}",
        "}");

    Compilation result = Compiler.javac()
        .withProcessors(new SecuredAnnotationProcessor())
        .withOptions("-Aproxybuilder.failOnStaticMethods=false")
        .compile(source);

    assertThat(result).failed();
    assertThat(result).hadErrorCount(1);
    assertThat(result).hadErrorContaining(
        "processing/unenforceable-security-annotation: @RequiresRole on "
            + "StaticService#reset cannot be enforced");
  }

  @Test
  @DisplayName("JS-SEC-156: a restriction annotation on a method excluded from the wrapper is a compile error")
  void annotatedExcludedMethodsRejected() {
    JavaFileObject skipped = JavaFileObjects.forSourceLines(
        "demo.SkippedService",
        "package demo;",
        "import com.svenruppert.proxybuilder.annotations.SkipProxy;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
        "",
        "@Secured",
        "public class SkippedService {",
        "    @SkipProxy",
        "    @RequiresRole(\"ADMIN\")",
        "    public void op() {}",
        "}");
    Compilation skippedResult = compile(skipped);
    assertThat(skippedResult).failed();
    assertThat(skippedResult).hadErrorContaining(
        "@RequiresRole on SkippedService#op cannot be enforced");
    assertThat(skippedResult).hadErrorContaining("excluded from the wrapper by @SkipProxy");

    JavaFileObject excluded = JavaFileObjects.forSourceLines(
        "demo.ExcludedService",
        "package demo;",
        "import com.svenruppert.proxybuilder.annotations.ProxyBuilderOptions;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
        "",
        "@Secured",
        "@ProxyBuilderOptions(excludeMethodNames = {\"op\"})",
        "public class ExcludedService {",
        "    @RequiresRole(\"ADMIN\")",
        "    public void op() {}",
        "    public void other() {}",
        "}");
    Compilation excludedResult = compile(excluded);
    assertThat(excludedResult).failed();
    assertThat(excludedResult).hadErrorContaining(
        "@RequiresRole on ExcludedService#op cannot be enforced");
    assertThat(excludedResult).hadErrorContaining(
        "excluded from the wrapper by @ProxyBuilderOptions(excludeMethodNames)");
  }

  @Test
  @DisplayName("JS-SEC-156: an annotated protected method inherited from a superclass is an error unless the subclass overrides it")
  void annotatedProtectedMethodOfSuperclassRejectedUnlessOverridden() {
    JavaFileObject base = JavaFileObjects.forSourceLines(
        "demo.BaseService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
        "",
        "public class BaseService {",
        "    @RequiresRole(\"ADMIN\")",
        "    protected void maintain() {}",
        "}");
    JavaFileObject inheriting = JavaFileObjects.forSourceLines(
        "demo.InheritingService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "",
        "@Secured",
        "public class InheritingService extends BaseService {",
        "    public void op() {}",
        "}");
    Compilation inherited = compile(base, inheriting);
    assertThat(inherited).failed();
    assertThat(inherited).hadErrorContaining(
        "@RequiresRole on BaseService#maintain cannot be enforced by the generated "
            + "wrapper of InheritingService");

    JavaFileObject overriding = JavaFileObjects.forSourceLines(
        "demo.OverridingService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
        "",
        "@Secured",
        "public class OverridingService extends BaseService {",
        "    @Override",
        "    @RequiresRole(\"ADMIN\")",
        "    public void maintain() {}",
        "}");
    Compilation overridden = compile(base, overriding);
    assertSucceededWithoutOtherWarnings(overridden);
    assertGenericGuardOnly(methodBody(generatedFileContent(overridden,
        "demo.OverridingServiceSecured"), "public void maintain("), "OverridingService");
  }

  @Test
  @DisplayName("JS-SEC-156: unannotated protected and package-private methods are still left alone without a diagnostic")
  void unannotatedNonPublicMethodsAreNotAnError() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.HelperService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
        "",
        "@Secured",
        "public class HelperService {",
        "    @RequiresRole(\"ADMIN\")",
        "    public void op() { helper(); internal(); }",
        "    protected void helper() {}",
        "    void internal() {}",
        "}");

    Compilation result = compile(source);

    assertSucceededWithoutOtherWarnings(result);
    String generated = generatedFileContent(result, "demo.HelperServiceSecured");
    if (generated.contains("helper()") || generated.contains("internal()")) {
      throw new AssertionError("non-public methods must not be overridden:\n" + generated);
    }
  }

  @Test
  @DisplayName("JS-SEC-156: a native and a custom restriction on one method fail with processing/multiple-security-annotations")
  void nativeAndCustomRestrictionOnOneMethodRejected() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.DoubleGuardService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.ProtectedBy;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "",
        "@Secured",
        "public class DoubleGuardService {",
        "    @RequiresRole(\"ADMIN\")",
        "    @ProtectedBy(OwnerOnly.class)",
        "    public void delete() {}",
        "}");

    Compilation result = compile(source, OWNER_ONLY);

    assertThat(result).failed();
    assertThat(result).hadErrorContaining(
        "processing/multiple-security-annotations: delete carries 2 security annotations");
    assertThat(result).hadErrorContaining("@RequiresRole, @ProtectedBy");
  }

  @Test
  @DisplayName("JS-SEC-156: a subclass that overrides its base's class-level restriction is not 'two annotations' and keeps its own")
  void subclassOverridesInheritedClassLevelRestriction() {
    JavaFileObject base = JavaFileObjects.forSourceLines(
        "demo.GuardedBase",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;",
        "",
        "@RequiresPermission(\"base:use\")",
        "public class GuardedBase {",
        "    public void inherited() {}",
        "}");
    JavaFileObject derived = JavaFileObjects.forSourceLines(
        "demo.GuardedDerived",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "",
        "@Secured",
        "@RequiresRole(\"USER\")",
        "public class GuardedDerived extends GuardedBase {",
        "    public void own() {}",
        "}");

    Compilation result = compile(base, derived);

    assertSucceededWithoutOtherWarnings(result);
    String generated = generatedFileContent(result, "demo.GuardedDerivedSecured");
    // declared in the @Secured class: the generic call (SB13); the run-time scanner
    // applies the class's own restriction, not the inherited one
    assertGenericGuardOnly(methodBody(generated, "public void own("), "GuardedDerived");
    // declared in the superclass: left to the run-time scanner, which starts at
    // the declaring class
    assertContains(methodBody(generated, "public void inherited("),
        "JCustosEnforcer.enforce(JCUSTOS_GUARD_METHOD_");
  }

  @Test
  @DisplayName("JS-SEC-156: a class-level restriction that is only inherited is resolved through the generic call")
  void inheritedClassLevelRestrictionUsesGenericCall() {
    JavaFileObject base = JavaFileObjects.forSourceLines(
        "demo.RoleBase",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
        "",
        "@RequiresRole(\"ADMIN\")",
        "public class RoleBase { }");
    JavaFileObject derived = JavaFileObjects.forSourceLines(
        "demo.RoleDerived",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "",
        "@Secured",
        "public class RoleDerived extends RoleBase {",
        "    public void op() {}",
        "}");

    Compilation result = compile(base, derived);

    assertSucceededWithoutOtherWarnings(result);
    assertContains(methodBody(generatedFileContent(result, "demo.RoleDerivedSecured"),
            "public void op("),
        "JCustosEnforcer.enforce(JCUSTOS_GUARD_METHOD_0, RoleDerived.class);");
  }

  @Test
  @DisplayName("@PropagateToken is no restriction - the method gets the generic guard, so deny-by-default applies")
  void propagateTokenIsNotARestriction() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.GatewayService",
        "package demo;",
        "import eu.jsentinel.jcustos.annotations.PropagateToken;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "",
        "@Secured",
        "@PropagateToken",
        "public class GatewayService {",
        "    @PropagateToken",
        "    public void call() {}",
        "    @PropagateToken",
        "    @RequiresRole(\"ADMIN\")",
        "    public void adminCall() {}",
        "    public void plain() {}",
        "}");

    Compilation result = compile(source);

    assertSucceededWithoutOtherWarnings(result);
    String generated = generatedFileContent(result, "demo.GatewayServiceSecured");
    // The run-time scanner ignores @PropagateToken as well (00.84.00), so the generic
    // call decides as for an unannotated method: no-op, or a denial under deny-by-default.
    assertContains(methodBody(generated, "public void call("),
        "JCustosEnforcer.enforce(JCUSTOS_GUARD_METHOD_");
    assertGenericGuardOnly(methodBody(generated, "public void adminCall("), "GatewayService");
    assertContains(methodBody(generated, "public void plain("),
        "JCustosEnforcer.enforce(JCUSTOS_GUARD_METHOD_");
  }

  @Test
  @DisplayName("a custom restriction next to @PropagateToken is enforced through the generic call")
  void customRestrictionNextToPropagateTokenIsGuarded() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.MixedGatewayService",
        "package demo;",
        "import eu.jsentinel.jcustos.annotations.PropagateToken;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "",
        "@Secured",
        "public class MixedGatewayService {",
        "    @PropagateToken",
        "    @AdminOnly",
        "    public void call() {}",
        "}");

    Compilation result = compile(source, ADMIN_ONLY, ADMIN_ONLY_EVALUATOR);

    assertSucceededWithoutOtherWarnings(result);
    assertContains(methodBody(generatedFileContent(result, "demo.MixedGatewayServiceSecured"),
            "public void call("),
        "JCustosEnforcer.enforce(JCUSTOS_GUARD_METHOD_0, MixedGatewayService.class);");
  }

  // ── SL021 (00.87.00, CWE-1188, CWE-862): a restriction bound to a class that is no evaluator ──

  /** Meant to restrict; bound to a class that implements neither evaluator. */
  private static final JavaFileObject MISBOUND = JavaFileObjects.forSourceLines(
      "demo.Misbound",
      "package demo;",
      "import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;",
      "import java.lang.annotation.Retention;",
      "import java.lang.annotation.RetentionPolicy;",
      "",
      "@Retention(RetentionPolicy.RUNTIME)",
      "@JCustosAnnotation(Misbound.Check.class)",
      "public @interface Misbound {",
      "    final class Check {}",
      "}");

  @Test
  @DisplayName("SL021: a restriction bound to a non-evaluator fails the compilation at the method")
  void misboundRestrictionFailsTheBuild() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.MisboundService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "",
        "@Secured",
        "public class MisboundService {",
        "    @Misbound",
        "    public void deleteAll() {}",
        "}");

    Compilation result = compile(source, MISBOUND);

    assertThat(result).failed();
    assertThat(result).hadErrorContaining("processing/restriction-without-evaluator: @Misbound "
        + "on deleteAll is bound to demo.Misbound.Check, which is neither an AccessEvaluator nor "
        + "an AuthorizationEvaluator");
    assertThat(result).hadErrorContaining("kind = JCustosAnnotation.Kind.ADVICE");
  }

  @Test
  @DisplayName("SL021: a misbound restriction on the class and in a composed annotation fails as well")
  void misboundRestrictionOnTheClassAndComposedFailsTheBuild() {
    JavaFileObject composed = JavaFileObjects.forSourceLines(
        "demo.ComposedMisbound",
        "package demo;",
        "import java.lang.annotation.Retention;",
        "import java.lang.annotation.RetentionPolicy;",
        "",
        "@Retention(RetentionPolicy.RUNTIME)",
        "@Misbound",
        "public @interface ComposedMisbound {}");
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.MisboundClassService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "",
        "@Secured",
        "@Misbound",
        "public class MisboundClassService {",
        "    @ComposedMisbound",
        "    public void purge() {}",
        "}");

    Compilation result = compile(source, MISBOUND, composed);

    assertThat(result).failed();
    assertThat(result).hadErrorContaining(
        "processing/restriction-without-evaluator: @Misbound on MisboundClassService");
    assertThat(result).hadErrorContaining("processing/restriction-without-evaluator: @Misbound "
        + "on purge (through @ComposedMisbound (composed of @Misbound))");
  }

  @Test
  @DisplayName("SL021: a binding declared ADVICE compiles without an error, like @PropagateToken")
  void adviceBindingCompiles() {
    JavaFileObject advice = JavaFileObjects.forSourceLines(
        "demo.AuditTag",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;",
        "import java.lang.annotation.Retention;",
        "import java.lang.annotation.RetentionPolicy;",
        "",
        "@Retention(RetentionPolicy.RUNTIME)",
        "@JCustosAnnotation(value = AuditTag.Advisor.class, kind = JCustosAnnotation.Kind.ADVICE)",
        "public @interface AuditTag {",
        "    final class Advisor {}",
        "}");
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.TaggedService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "",
        "@Secured",
        "public class TaggedService {",
        "    @AuditTag",
        "    public void call() {}",
        "}");

    Compilation result = compile(source, advice);

    assertSucceededWithoutOtherWarnings(result);
    assertContains(methodBody(generatedFileContent(result, "demo.TaggedServiceSecured"),
            "public void call("),
        "JCustosEnforcer.enforce(JCUSTOS_GUARD_METHOD_");
  }

  // ── XR06 (00.84.00, CWE-862): restrictions the scanner applies to unwrapped methods ──

  private static final JavaFileObject RESTRICTED_CONTRACT = JavaFileObjects.forSourceLines(
      "demo.RestrictedContract",
      "package demo;",
      "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
      "",
      "public interface RestrictedContract {",
      "    @RequiresRole(\"ADMIN\")",
      "    void purge();",
      "}");

  private static final JavaFileObject RESTRICTED_BASE = JavaFileObjects.forSourceLines(
      "demo.RestrictedBase",
      "package demo;",
      "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
      "",
      "public class RestrictedBase {",
      "    @RequiresRole(\"ADMIN\")",
      "    protected void maintain() {}",
      "}");

  @Test
  @DisplayName("XR06: an unannotated override of a restricted declaration that the wrapper leaves out is a compile error")
  void excludedOverrideOfRestrictedDeclarationRejected() {
    String[][] variants = {
        {"@com.svenruppert.proxybuilder.annotations.SkipProxy public void purge() {}",
            "excluded from the wrapper by @SkipProxy"},
        {"public final void purge() {}", "is final"}};
    for (String[] variant : variants) {
      JavaFileObject source = JavaFileObjects.forSourceLines(
          "demo.PurgingService",
          "package demo;",
          "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
          "",
          "@Secured",
          "public class PurgingService implements RestrictedContract {",
          "    " + variant[0],
          "    public void op() {}",
          "}");

      Compilation result = compile(source, RESTRICTED_CONTRACT);

      assertThat(result).failed();
      assertThat(result).hadErrorContaining("processing/unenforceable-security-annotation: "
          + "PurgingService#purge overrides or implements RestrictedContract#purge, whose "
          + "@RequiresRole applies to it at run time");
      assertThat(result).hadErrorContaining(variant[1]);
    }

    JavaFileObject byName = JavaFileObjects.forSourceLines(
        "demo.NamedPurgingService",
        "package demo;",
        "import com.svenruppert.proxybuilder.annotations.ProxyBuilderOptions;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "",
        "@Secured",
        "@ProxyBuilderOptions(excludeMethodNames = {\"purge\"})",
        "public class NamedPurgingService implements RestrictedContract {",
        "    public void purge() {}",
        "}");
    Compilation named = compile(byName, RESTRICTED_CONTRACT);
    assertThat(named).failed();
    assertThat(named).hadErrorContaining("NamedPurgingService#purge overrides or implements "
        + "RestrictedContract#purge");
    assertThat(named).hadErrorContaining("@ProxyBuilderOptions(excludeMethodNames)");

    JavaFileObject protectedOverride = JavaFileObjects.forSourceLines(
        "demo.MaintainingService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "",
        "@Secured",
        "public class MaintainingService extends RestrictedBase {",
        "    @Override",
        "    protected void maintain() {}",
        "    public void op() {}",
        "}");
    Compilation hidden = compile(protectedOverride, RESTRICTED_BASE);
    assertThat(hidden).failed();
    assertThat(hidden).hadErrorContaining("MaintainingService#maintain overrides or implements "
        + "RestrictedBase#maintain, whose @RequiresRole applies to it at run time");
    assertThat(hidden).hadErrorContaining("is protected");
  }

  @Test
  @DisplayName("XR06: a class-level restriction on a public method the wrapper leaves out is a compile error")
  void classLevelRestrictionOnExcludedPublicMethodRejected() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.GuardedClassService",
        "package demo;",
        "import com.svenruppert.proxybuilder.annotations.SkipProxy;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "",
        "@Secured",
        "@RequiresRole(\"ADMIN\")",
        "public class GuardedClassService {",
        "    @SkipProxy",
        "    public void export() {}",
        "    public final void reset() {}",
        "    public void op() { helper(); }",
        "    protected void helper() {}",
        "}");

    Compilation result = compile(source);

    assertThat(result).failed();
    // proxybuilder reports the final method itself as well; the protected helper is
    // not part of the public surface and is left alone
    if (result.errors().stream().anyMatch(error -> error.getMessage(null).contains("helper"))) {
      throw new AssertionError("a protected helper must not be reported: " + result.errors());
    }
    assertThat(result).hadErrorContaining("processing/unenforceable-security-annotation: the "
        + "class-level restriction @RequiresRole of GuardedClassService applies to "
        + "GuardedClassService#export at run time");
    assertThat(result).hadErrorContaining("excluded from the wrapper by @SkipProxy");
    assertThat(result).hadErrorContaining("applies to GuardedClassService#reset at run time");
  }

  @Test
  @DisplayName("XR06: @PublicRoute opens an excluded method; without any restriction it is a deny-by-default warning")
  void excludedPublicMethodWithoutRestrictionWarns() {
    JavaFileObject source = JavaFileObjects.forSourceLines(
        "demo.LooseService",
        "package demo;",
        "import com.svenruppert.proxybuilder.annotations.SkipProxy;",
        "import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "",
        "@Secured",
        "public class LooseService implements RestrictedContract {",
        "    @SkipProxy",
        "    public void status() {}",
        "    @SkipProxy",
        "    @PublicRoute",
        "    public void health() {}",
        "    @SkipProxy",
        "    @PublicRoute",
        "    public void purge() {}",
        "    public void op() {}",
        "}");

    Compilation result = compile(source, RESTRICTED_CONTRACT);

    assertThat(result).succeeded();
    assertEquals(1, warningsOtherThanSourceClassInstantiable(result).size(),
        result.warnings().toString());
    assertThat(result).hadWarningContaining("processing/deny-by-default-not-applied: "
        + "LooseService#status is not overridden by the generated wrapper of LooseService");
  }

  // ── XR08 (00.84.00, CWE-862): a restriction composed more than one level deep ──

  private static final JavaFileObject COMPOSED_ADMIN = JavaFileObjects.forSourceLines(
      "demo.ComposedAdmin",
      "package demo;",
      "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
      "import java.lang.annotation.Retention;",
      "import java.lang.annotation.RetentionPolicy;",
      "",
      "@Retention(RetentionPolicy.RUNTIME)",
      "@RequiresRole(\"ADMIN\")",
      "public @interface ComposedAdmin { }");

  private static final JavaFileObject SUPER_ADMIN = JavaFileObjects.forSourceLines(
      "demo.SuperAdmin",
      "package demo;",
      "import java.lang.annotation.Retention;",
      "import java.lang.annotation.RetentionPolicy;",
      "",
      "@Retention(RetentionPolicy.RUNTIME)",
      "@ComposedAdmin",
      "public @interface SuperAdmin { }");

  @Test
  @DisplayName("XR08: a restriction composed two levels deep is a compile error on a method and on the class")
  void nestedCompositionRejected() {
    JavaFileObject onMethod = JavaFileObjects.forSourceLines(
        "demo.DeepService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "",
        "@Secured",
        "public class DeepService {",
        "    @SuperAdmin",
        "    public void purge() {}",
        "}");
    Compilation methodResult = compile(onMethod, COMPOSED_ADMIN, SUPER_ADMIN);
    assertThat(methodResult).failed();
    assertThat(methodResult).hadErrorContaining("processing/nested-composed-security-annotation: "
        + "@SuperAdmin on purge carries @ComposedAdmin, which composes a restriction itself");

    JavaFileObject onClass = JavaFileObjects.forSourceLines(
        "demo.DeepClassService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "",
        "@Secured",
        "@SuperAdmin",
        "public class DeepClassService {",
        "    public void purge() {}",
        "}");
    Compilation classResult = compile(onClass, COMPOSED_ADMIN, SUPER_ADMIN);
    assertThat(classResult).failed();
    assertThat(classResult).hadErrorContaining(
        "@SuperAdmin on DeepClassService carries @ComposedAdmin");

    JavaFileObject oneLevel = JavaFileObjects.forSourceLines(
        "demo.ShallowService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "",
        "@Secured",
        "public class ShallowService {",
        "    @ComposedAdmin",
        "    public void purge() {}",
        "}");
    assertSucceededWithoutOtherWarnings(compile(oneLevel, COMPOSED_ADMIN));
  }

  // ── helpers ──────────────────────────────────────────────────────

  /**
   * SB13 (CWE-778): {@code body} guards its call with the generic
   * {@code JCustosEnforcer.enforce(Method, Class)} against {@code securedClass} - the call
   * {@code SecuredProxy} makes - and with nothing else; no explicit {@code require*} check
   * is lowered into it.
   */
  private static void assertGenericGuardOnly(String body, String securedClass) {
    assertContains(body, "JCustosEnforcer.enforce(JCUSTOS_GUARD_METHOD_");
    assertContains(body, ", " + securedClass + ".class);");
    if (body.contains("JCustosEnforcer.require")) {
      throw new AssertionError("an explicit require* check was lowered into:\n" + body);
    }
  }

  /** The guard field {@code body} hands to {@code JCustosEnforcer.enforce}. */
  private static String guardFieldOf(String body) {
    String marker = "JCustosEnforcer.enforce(";
    int start = body.indexOf(marker);
    if (start < 0) {
      throw new AssertionError("no enforce call in:\n" + body);
    }
    start += marker.length();
    return body.substring(start, body.indexOf(',', start));
  }

  private static void assertContains(String haystack, String needle) {
    if (!haystack.contains(needle)) {
      throw new AssertionError("expected to find\n  " + needle + "\nin:\n" + haystack);
    }
  }

  private static void assertBefore(String haystack, String first, String second) {
    int firstIdx = haystack.indexOf(first);
    int secondIdx = haystack.indexOf(second);
    if (firstIdx < 0 || secondIdx < 0 || firstIdx > secondIdx) {
      throw new AssertionError("expected '" + first + "' before '" + second + "' in:\n"
          + haystack);
    }
  }

  /** The text of one generated method, from its signature to the closing brace. */
  private static String methodBody(String generated, String signaturePrefix) {
    int start = generated.indexOf(signaturePrefix);
    if (start < 0) {
      throw new AssertionError("no method '" + signaturePrefix + "' in:\n" + generated);
    }
    int end = generated.indexOf("\n  }\n", start);
    if (end < 0) {
      throw new AssertionError("unterminated method '" + signaturePrefix + "' in:\n"
          + generated);
    }
    return generated.substring(start, end);
  }

  private static String generatedFileContent(Compilation compilation, String qualifiedName) {
    return compilation.generatedSourceFiles().stream()
        .filter(jfo -> jfo.getName().endsWith(qualifiedName.replace('.', '/') + ".java"))
        .findFirst()
        .map(jfo -> {
          try (var reader = jfo.openReader(true)) {
            StringBuilder sb = new StringBuilder();
            char[] buf = new char[1024];
            int n;
            while ((n = reader.read(buf)) > 0) {
              sb.append(buf, 0, n);
            }
            return sb.toString();
          } catch (Exception e) {
            throw new AssertionError("could not read " + qualifiedName, e);
          }
        })
        .orElseThrow(() -> new AssertionError(
            "no generated source file matched " + qualifiedName
                + "; generated: " + compilation.generatedSourceFiles()));
  }
}
