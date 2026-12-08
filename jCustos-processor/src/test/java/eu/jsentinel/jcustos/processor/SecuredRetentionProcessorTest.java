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

import com.google.testing.compile.JavaFileObjects;
import eu.jsentinel.jcustos.authorization.api.AccessDeniedException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.StandardLocation;
import javax.tools.ToolProvider;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import static eu.jsentinel.jcustos.processor.GeneratedWrapperHarness.bindSubject;
import static eu.jsentinel.jcustos.processor.GeneratedWrapperHarness.call;
import static eu.jsentinel.jcustos.processor.GeneratedWrapperHarness.unbindSubject;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB43 (CWE-862, CWE-693): a restriction annotation without
 * {@code @Retention(RetentionPolicy.RUNTIME)} is visible to the processor but not to
 * the run-time scanner, which reads annotations through reflection. Before the fix the
 * processor emitted a guard that granted every call under allow-by-omission and listed
 * the method as {@code secured} in the wrapper index. Now the compilation fails with
 * {@code processing/restriction-not-runtime-retained}, and neither a wrapper nor an index
 * row is written. The JDK compiler writes into real directories, because the in-memory
 * harness hides the generated files of a failed compilation; the control case runs the
 * generated wrapper against the real {@code JCustosEnforcer}.
 */
@DisplayName("SB43 - a restriction annotation not retained at run time fails the build")
class SecuredRetentionProcessorTest {

  private static final String DIAG = "processing/restriction-not-runtime-retained";
  private static final String INDEX_PATH = "META-INF/jcustos/generated-wrappers.idx";

  /** The service of the finding's PoC; {@code deleteAll} carries {@code @AdminOnly}. */
  private static final String REPORT_SERVICE = """
      package demo;
      import eu.jsentinel.jcustos.authorization.annotations.Secured;
      @Secured public class ReportService {
        @AdminOnly public String deleteAll() { return "ALL REPORTS DELETED"; }
        public String list() { return "reports"; }
      }
      """;

  /** Grants when the subject holds the role {@code ADMIN}. */
  private static final String ADMIN_CHECK_EVALUATOR = """
      package demo;
      import eu.jsentinel.jcustos.authorization.api.AccessEvaluator;
      import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
      import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
      import eu.jsentinel.jcustos.authorization.navigation.AccessDecision;
      public final class AdminCheckEvaluator implements AccessEvaluator<java.lang.annotation.Annotation> {
        @Override
        public AccessDecision evaluate(AccessContext context, java.lang.annotation.Annotation annotation) {
          boolean admin = context.subject()
              .map(subject -> subject.roleNames().contains(new RoleName("ADMIN")))
              .orElse(false);
          return admin ? AccessDecision.granted()
                       : AccessDecision.rerouteToError(SecurityException.class, "admins only");
        }
      }
      """;

  @TempDir
  Path work;

  @AfterEach
  void tearDown() {
    GeneratedWrapperHarness.resetServices();
  }

  // ── cases 1 and 2: a composed restriction without run-time retention ──

  @Test
  @DisplayName("case 1: composed @RequiresRole without @Retention - error at the method, no wrapper, no index row")
  void composedWithoutRetention_failsTheBuild() throws IOException {
    Outcome outcome = compile(List.of(),
        source("AdminOnly", composedAdminOnly("")),
        source("ReportService", REPORT_SERVICE));

    assertFalse(outcome.success(), outcome.toString());
    assertTrue(outcome.hasError(DIAG + ": @AdminOnly on deleteAll is not @Retention(RUNTIME) "
        + "but CLASS (the Java default)"), outcome.toString());
    assertTrue(outcome.errorAt(DIAG, "deleteAll"), outcome.toString());
    assertNoWrapperAndNoIndexRow("ReportService");
  }

  @ParameterizedTest(name = "case 2: @Retention({0})")
  @ValueSource(strings = {"SOURCE", "CLASS"})
  @DisplayName("case 2: composed @RequiresRole with an explicit SOURCE or CLASS retention - error, no wrapper")
  void composedWithExplicitShortRetention_failsTheBuild(String policy) throws IOException {
    Outcome outcome = compile(List.of(),
        source("AdminOnly", composedAdminOnly("@Retention(RetentionPolicy." + policy + ")")),
        source("ReportService", REPORT_SERVICE));

    assertFalse(outcome.success(), outcome.toString());
    assertTrue(outcome.hasError(DIAG + ": @AdminOnly on deleteAll is not @Retention(RUNTIME) but "
        + policy + ";"), outcome.toString());
    assertNoWrapperAndNoIndexRow("ReportService");
  }

  // ── case 3: a restriction bound directly through @JCustosAnnotation ──

  @Test
  @DisplayName("case 3: @JCustosAnnotation(evaluator) without @Retention - error, no wrapper")
  void directBindingWithoutRetention_failsTheBuild() throws IOException {
    Outcome outcome = compile(List.of(),
        source("AdminCheckEvaluator", ADMIN_CHECK_EVALUATOR),
        source("AdminOnly", """
            package demo;
            import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;
            import java.lang.annotation.ElementType;
            import java.lang.annotation.Target;
            @Target({ElementType.METHOD, ElementType.TYPE})
            @JCustosAnnotation(AdminCheckEvaluator.class)
            public @interface AdminOnly { }
            """),
        source("ReportService", REPORT_SERVICE));

    assertFalse(outcome.success(), outcome.toString());
    assertTrue(outcome.hasError(DIAG + ": @AdminOnly on deleteAll is not @Retention(RUNTIME)"),
        outcome.toString());
    assertNoWrapperAndNoIndexRow("ReportService");
  }

  // ── case 4: the carrier is retained, the restriction it is composed of is not ──

  @Test
  @DisplayName("case 4: a RUNTIME carrier composed of an own restriction without @Retention - error, no wrapper")
  void composedOfRestrictionWithoutRetention_failsTheBuild() throws IOException {
    Outcome outcome = compile(List.of(),
        source("AdminCheckEvaluator", ADMIN_CHECK_EVALUATOR),
        source("AdminCheck", """
            package demo;
            import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;
            import java.lang.annotation.ElementType;
            import java.lang.annotation.Target;
            @Target({ElementType.ANNOTATION_TYPE, ElementType.METHOD, ElementType.TYPE})
            @JCustosAnnotation(AdminCheckEvaluator.class)
            public @interface AdminCheck { }
            """),
        source("AdminOnly", """
            package demo;
            import java.lang.annotation.ElementType;
            import java.lang.annotation.Retention;
            import java.lang.annotation.RetentionPolicy;
            import java.lang.annotation.Target;
            @Retention(RetentionPolicy.RUNTIME)
            @Target({ElementType.METHOD, ElementType.TYPE})
            @AdminCheck
            public @interface AdminOnly { }
            """),
        source("ReportService", REPORT_SERVICE));

    assertFalse(outcome.success(), outcome.toString());
    assertTrue(outcome.hasError(DIAG + ": @AdminCheck on deleteAll (through @AdminOnly (composed of "
        + "@AdminCheck)) is not @Retention(RUNTIME)"), outcome.toString());
    assertFalse(outcome.hasError(DIAG + ": @AdminOnly"),
        "the carrier is retained at run time and must not be reported: " + outcome);
    assertNoWrapperAndNoIndexRow("ReportService");
  }

  // ── case 5: class level, superclass and interface ─────────────────

  @Test
  @DisplayName("case 5: on the @Secured class itself - error at the class, no wrapper")
  void onSecuredClass_failsTheBuild() throws IOException {
    Outcome outcome = compile(List.of(),
        source("AdminOnly", composedAdminOnly("")),
        source("ReportService", """
            package demo;
            import eu.jsentinel.jcustos.authorization.annotations.Secured;
            @Secured @AdminOnly public class ReportService {
              public String deleteAll() { return "ALL REPORTS DELETED"; }
            }
            """));

    assertFalse(outcome.success(), outcome.toString());
    assertTrue(outcome.hasError(DIAG + ": @AdminOnly on ReportService is not"), outcome.toString());
    assertTrue(outcome.errorAt(DIAG, "ReportService"), outcome.toString());
    assertNoWrapperAndNoIndexRow("ReportService");
  }

  @Test
  @DisplayName("case 5: on a superclass - error at the superclass, no wrapper")
  void onSuperclass_failsTheBuild() throws IOException {
    Outcome outcome = compile(List.of(),
        source("AdminOnly", composedAdminOnly("")),
        source("BaseReports", """
            package demo;
            @AdminOnly public class BaseReports {
              public String deleteAll() { return "ALL REPORTS DELETED"; }
            }
            """),
        source("ReportService", """
            package demo;
            import eu.jsentinel.jcustos.authorization.annotations.Secured;
            @Secured public class ReportService extends BaseReports { }
            """));

    assertFalse(outcome.success(), outcome.toString());
    assertTrue(outcome.hasError(DIAG + ": @AdminOnly on BaseReports is not"), outcome.toString());
    assertNoWrapperAndNoIndexRow("ReportService");
  }

  @Test
  @DisplayName("case 5: on an implemented interface and its method - error at both, no wrapper")
  void onInterface_failsTheBuild() throws IOException {
    Outcome outcome = compile(List.of(),
        source("AdminOnly", composedAdminOnly("")),
        source("Reports", """
            package demo;
            @AdminOnly public interface Reports {
              @AdminOnly String purge();
            }
            """),
        source("ReportService", """
            package demo;
            import eu.jsentinel.jcustos.authorization.annotations.Secured;
            @Secured public class ReportService implements Reports {
              @Override public String purge() { return "purged"; }
            }
            """));

    assertFalse(outcome.success(), outcome.toString());
    assertTrue(outcome.hasError(DIAG + ": @AdminOnly on Reports is not"), outcome.toString());
    assertTrue(outcome.hasError(DIAG + ": @AdminOnly on purge is not"), outcome.toString());
    assertNoWrapperAndNoIndexRow("ReportService");
  }

  // ── case 6: the annotation is a binary type on the class path ─────

  @Test
  @DisplayName("case 6: the annotation compiled beforehand and read from a class file - error, no wrapper")
  void binaryAnnotationWithoutRetention_failsTheBuild() throws IOException {
    Path library = Files.createDirectories(work.resolve("library"));
    Path librarySource = Files.createDirectories(work.resolve("library-src/demo"))
        .resolve("AdminOnly.java");
    Files.writeString(librarySource, composedAdminOnly(""));
    Outcome prepared = compileInto(library, List.of("-proc:none"), List.of(librarySource));
    assertTrue(prepared.success(), prepared.toString());

    Outcome outcome = compile(
        List.of("-classpath", System.getProperty("java.class.path") + File.pathSeparator + library),
        source("ReportService", REPORT_SERVICE));

    assertFalse(outcome.success(), outcome.toString());
    assertTrue(outcome.hasError(DIAG + ": @AdminOnly on deleteAll is not @Retention(RUNTIME) "
        + "but CLASS (the Java default)"), outcome.toString());
    assertNoWrapperAndNoIndexRow("ReportService");
  }

  // ── case 7 and 8: the control case ───────────────────────────────

  @Test
  @DisplayName("case 7/8: with @Retention(RUNTIME) the build succeeds and the index lists deleteAll as secured")
  void composedWithRuntimeRetention_compilesAndIsIndexed() throws IOException {
    Outcome outcome = compile(List.of(),
        source("AdminOnly", composedAdminOnly("@Retention(RetentionPolicy.RUNTIME)")),
        source("ReportService", REPORT_SERVICE));

    assertTrue(outcome.success(), outcome.toString());
    assertFalse(outcome.hasError(DIAG), outcome.toString());
    assertTrue(wrapperGenerated("ReportService"), outcome.toString());
    assertTrue(indexRows("ReportService").stream().anyMatch(row -> row.endsWith(":deleteAll:secured")),
        "the control case must be indexed as secured: " + indexRows("ReportService"));
  }

  @Test
  @DisplayName("case 7: with @Retention(RUNTIME) the wrapper denies an anonymous caller and one without ADMIN")
  void composedWithRuntimeRetention_isEnforcedAtRunTime() throws Throwable {
    GeneratedWrapperHarness.installServices();
    GeneratedWrapperHarness harness = GeneratedWrapperHarness.compile(
        JavaFileObjects.forSourceString("demo.AdminOnly",
            composedAdminOnly("@Retention(RetentionPolicy.RUNTIME)")),
        JavaFileObjects.forSourceString("demo.ReportService", REPORT_SERVICE));
    Object reports = harness.newWrapper("demo.ReportService");

    unbindSubject();
    assertThrows(AccessDeniedException.class, () -> call(reports, "deleteAll"));

    bindSubject("guest", Set.of("USER"), Set.of());
    assertThrows(AccessDeniedException.class, () -> call(reports, "deleteAll"));

    bindSubject("root", Set.of("ADMIN"), Set.of());
    assertEquals("ALL REPORTS DELETED", call(reports, "deleteAll"));
  }

  // ── helpers ──────────────────────────────────────────────────────

  /** {@code @RequiresRole("ADMIN") @interface AdminOnly} with the given retention line. */
  private static String composedAdminOnly(String retention) {
    return """
        package demo;
        import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
        import java.lang.annotation.ElementType;
        import java.lang.annotation.Retention;
        import java.lang.annotation.RetentionPolicy;
        import java.lang.annotation.Target;
        %s
        @RequiresRole("ADMIN")
        @Target({ElementType.METHOD, ElementType.TYPE})
        public @interface AdminOnly { }
        """.formatted(retention);
  }

  private record Outcome(boolean success, List<Diagnostic<? extends JavaFileObject>> diagnostics) {
    boolean hasError(String text) {
      return diagnostics.stream().anyMatch(d -> d.getKind() == Diagnostic.Kind.ERROR
          && d.getMessage(Locale.ROOT).contains(text));
    }

    /** Whether an error containing {@code text} points at a line that names {@code element}. */
    boolean errorAt(String text, String element) {
      return diagnostics.stream().anyMatch(d -> d.getKind() == Diagnostic.Kind.ERROR
          && d.getMessage(Locale.ROOT).contains(text)
          && d.getSource() != null
          && lineOf(d).contains(element));
    }

    private static String lineOf(Diagnostic<? extends JavaFileObject> diagnostic) {
      try {
        String[] lines = diagnostic.getSource().getCharContent(true).toString().split("\n");
        return lines[(int) diagnostic.getLineNumber() - 1];
      } catch (IOException e) {
        throw new AssertionError(e);
      }
    }

    @Override
    public String toString() {
      StringBuilder text = new StringBuilder("success=").append(success);
      diagnostics.forEach(d -> text.append("\n  ").append(d.getKind()).append(' ')
          .append(d.getMessage(Locale.ROOT)));
      return text.toString();
    }
  }

  private Path source(String simpleName, String code) throws IOException {
    Path dir = Files.createDirectories(work.resolve("src/demo"));
    return Files.writeString(dir.resolve(simpleName + ".java"), code);
  }

  private boolean wrapperGenerated(String simpleName) {
    return Files.exists(work.resolve("generated/demo/" + simpleName + "Secured.java"));
  }

  /** The wrapper-index rows of {@code demo.<simpleName>}; empty when no index was written. */
  private List<String> indexRows(String simpleName) {
    Path index = work.resolve("classes").resolve(INDEX_PATH);
    if (!Files.exists(index)) {
      return List.of();
    }
    try {
      return Files.readAllLines(index, StandardCharsets.UTF_8).stream()
          .filter(row -> row.startsWith("demo." + simpleName + ":"))
          .toList();
    } catch (IOException e) {
      throw new AssertionError(e);
    }
  }

  private void assertNoWrapperAndNoIndexRow(String simpleName) {
    assertFalse(wrapperGenerated(simpleName),
        "a wrapper whose guard sees nothing at run time must not be generated");
    assertEquals(List.of(), indexRows(simpleName),
        "the wrapper index must not list a guard that sees nothing at run time");
  }

  private Outcome compile(List<String> options, Path... sources) throws IOException {
    List<String> arguments = new ArrayList<>(List.of("-proc:full"));
    arguments.addAll(options);
    return compileInto(Files.createDirectories(work.resolve("classes")), arguments,
        List.of(sources), new SecuredAnnotationProcessor());
  }

  private Outcome compileInto(Path classes, List<String> options, List<Path> sources)
      throws IOException {
    return compileInto(classes, options, sources, null);
  }

  private Outcome compileInto(Path classes, List<String> options, List<Path> sources,
                              SecuredAnnotationProcessor processor) throws IOException {
    Path generated = Files.createDirectories(work.resolve("generated"));
    JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
    DiagnosticCollector<JavaFileObject> collector = new DiagnosticCollector<>();
    try (StandardJavaFileManager files =
             javac.getStandardFileManager(collector, Locale.ROOT, StandardCharsets.UTF_8)) {
      files.setLocationFromPaths(StandardLocation.CLASS_OUTPUT, List.of(classes));
      files.setLocationFromPaths(StandardLocation.SOURCE_OUTPUT, List.of(generated));
      JavaCompiler.CompilationTask task = javac.getTask(null, files, collector, options, null,
          files.getJavaFileObjectsFromPaths(sources));
      if (processor != null) {
        task.setProcessors(List.of(processor));
      }
      boolean success = task.call();
      return new Outcome(success, List.copyOf(collector.getDiagnostics()));
    }
  }
}
