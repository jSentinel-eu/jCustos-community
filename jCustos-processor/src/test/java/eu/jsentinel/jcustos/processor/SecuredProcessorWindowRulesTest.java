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
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.annotation.processing.Processor;
import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.StandardLocation;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.ServiceLoader;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static com.google.testing.compile.CompilationSubject.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * PIT V00.87.00: rules of {@link SecuredAnnotationProcessor} added in this window that the other
 * processor tests reach without pinning - the guard field of a superfluous overload is dropped
 * with it (SC102), a method that declares checked exceptions is not mistaken for one that does
 * not override (SC102), a misbound restriction keeps the wrapper from being written also when
 * the binding names {@code Kind.RESTRICTION} explicitly (SL021), and a member that Lombok adds
 * after the wrapper is checked for a restriction the run-time scanner cannot see (SC021, SB43),
 * exactly once. The real processor through compile-testing, the JDK compiler into real
 * directories where the generated files of a failed compilation are needed, and the real Lombok
 * processor. No mocks.
 */
@DisplayName("SecuredAnnotationProcessor - rules of 00.87.00 pinned (PIT V00.87.00)")
class SecuredProcessorWindowRulesTest {

  private static final String RETENTION = "processing/restriction-not-runtime-retained";
  private static final String WITHOUT_EVALUATOR = "processing/restriction-without-evaluator";
  private static final String LOMBOK_PROCESSOR =
      "lombok.launch.AnnotationProcessorHider$AnnotationProcessor";
  private static final Pattern GUARD_FIELD = Pattern.compile("\\b(JCUSTOS_GUARD_METHOD_\\d+)\\b");

  private static final JavaFileObject PAYLOAD = JavaFileObjects.forSourceString("p.Payload", """
      package p;
      public interface Payload { }
      """);
  private static final JavaFileObject MESSAGE = JavaFileObjects.forSourceString("p.Message", """
      package p;
      public class Message implements Payload { }
      """);
  private static final JavaFileObject HANDLER = JavaFileObjects.forSourceString("p.Handler", """
      package p;
      public abstract class Handler<Message> {
        public void handle(Message m) { }
      }
      """);

  @TempDir
  Path work;

  @AfterEach
  void resetServices() {
    GeneratedWrapperHarness.resetServices();
  }

  private static Compilation compile(JavaFileObject... sources) {
    return Compiler.javac().withProcessors(new SecuredAnnotationProcessor()).compile(sources);
  }

  private static String generated(Compilation compilation, String qualifiedName) {
    String path = qualifiedName.replace('.', '/') + ".java";
    JavaFileObject file = compilation.generatedFile(StandardLocation.SOURCE_OUTPUT, path)
        .orElseThrow(() -> new AssertionError("no generated " + path));
    try {
      return file.getCharContent(true).toString();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  /** Every guard field the wrapper declares, each with the number of times its name occurs. */
  private static void assertEveryGuardFieldIsUsed(String wrapper) {
    List<String> names = new ArrayList<>();
    Matcher matcher = GUARD_FIELD.matcher(wrapper);
    while (matcher.find()) {
      names.add(matcher.group(1));
    }
    assertFalse(names.isEmpty(), "the wrapper guards its methods:\n" + wrapper);
    for (String name : names.stream().distinct().toList()) {
      long occurrences = names.stream().filter(name::equals).count();
      assertTrue(occurrences >= 2,
          "guard field " + name + " is declared but guards no method:\n" + wrapper);
    }
  }

  @Test
  @DisplayName("SC102: the guard field of a dropped superfluous overload is dropped with it")
  void superfluousOverload_leavesNoGuardFieldBehind() {
    JavaFileObject svc = JavaFileObjects.forSourceString("p.Svc", """
        package p;
        import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
        import eu.jsentinel.jcustos.authorization.annotations.Secured;
        @Secured @RequiresRole("ADMIN")
        public class Svc extends Handler<Payload> {
          public Svc() { }
          @Override public void handle(Payload m) { super.handle(m); }
          public void ping() { }
        }
        """);

    Compilation compilation = compile(PAYLOAD, MESSAGE, HANDLER, svc);

    assertThat(compilation).succeeded();
    String wrapper = generated(compilation, "p.SvcSecured");
    assertEveryGuardFieldIsUsed(wrapper);
    assertEquals(1, wrapper.split("public void handle\\(", -1).length - 1,
        "one handle method, the override:\n" + wrapper);
  }

  @Test
  @DisplayName("SC102: methods declaring checked exceptions - own and inherited - are wrapped")
  void checkedExceptions_doNotLookLikeAMissingOverride() {
    JavaFileObject base = JavaFileObjects.forSourceString("p.Loader", """
        package p;
        public class Loader {
          public String load(String name) throws java.io.IOException { return name; }
        }
        """);
    JavaFileObject svc = JavaFileObjects.forSourceString("p.Store", """
        package p;
        import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
        import eu.jsentinel.jcustos.authorization.annotations.Secured;
        @Secured @RequiresRole("ADMIN")
        public class Store extends Loader {
          public Store() { }
          public void save(String name) throws java.io.IOException, InterruptedException { }
        }
        """);

    Compilation compilation = compile(base, svc);

    assertThat(compilation).succeeded();
    String wrapper = generated(compilation, "p.StoreSecured");
    assertTrue(wrapper.contains("public String load(final String name) throws IOException"), wrapper);
    assertTrue(wrapper.contains("public void save(final String name) throws IOException, InterruptedException"),
        wrapper);
  }

  private static final String MISBOUND_EXPLICIT = """
      package demo;
      import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;
      import java.lang.annotation.Retention;
      import java.lang.annotation.RetentionPolicy;
      @Retention(RetentionPolicy.RUNTIME)
      @JCustosAnnotation(value = MisboundExplicit.Check.class, kind = JCustosAnnotation.Kind.RESTRICTION)
      public @interface MisboundExplicit {
        final class Check {}
      }
      """;

  private static final String MISBOUND_SERVICE = """
      package demo;
      import eu.jsentinel.jcustos.authorization.annotations.Secured;
      @Secured
      public class MisboundService {
        @MisboundExplicit
        public void deleteAll() {}
      }
      """;

  @Test
  @DisplayName("SL021: kind = RESTRICTION bound to a non-evaluator fails, and no wrapper is written")
  void explicitRestrictionKind_misbound_writesNoWrapper() throws IOException {
    Outcome outcome = compileToDirectories(List.of(new SecuredAnnotationProcessor()),
        source("demo", "MisboundExplicit", MISBOUND_EXPLICIT),
        source("demo", "MisboundService", MISBOUND_SERVICE));

    assertFalse(outcome.success(), outcome.toString());
    assertEquals(1, outcome.errorCount(WITHOUT_EVALUATOR + ": @MisboundExplicit on deleteAll"),
        outcome.toString());
    assertFalse(Files.exists(work.resolve("generated/demo/MisboundServiceSecured.java")),
        "a wrapper whose restriction names no evaluator must not be written");
  }

  private static final String ADMIN_ONLY_CLASS_RETAINED = """
      package p;
      import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
      import java.lang.annotation.ElementType;
      import java.lang.annotation.Target;
      @Target({ElementType.METHOD, ElementType.TYPE})
      @RequiresRole("ADMIN")
      public @interface AdminOnly { }
      """;

  private static final String CFG_LATE_UNRETAINED = """
      package p;
      import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
      import eu.jsentinel.jcustos.authorization.annotations.Secured;
      @Secured
      public class Cfg {
        @lombok.Setter(onMethod_ = @AdminOnly) private String adminEmail;
        @RequiresRole("ADMIN") public void ping() { }
      }
      """;

  @Test
  @DisplayName("SC021: a member Lombok adds after the wrapper is checked for run-time retention once")
  void lateMember_withUnretainedRestriction_isReportedOnce() throws IOException {
    Outcome outcome = compileToDirectories(List.of(new SecuredAnnotationProcessor(), lombokProcessor()),
        source("p", "AdminOnly", ADMIN_ONLY_CLASS_RETAINED),
        source("p", "Cfg", CFG_LATE_UNRETAINED));

    assertFalse(outcome.success(), outcome.toString());
    assertEquals(1, outcome.errorCount(RETENTION + ": @AdminOnly on setAdminEmail"),
        outcome.toString());
    assertEquals(0, outcome.errorCount(RETENTION + ": @RequiresRole on ping"), outcome.toString());
    assertEquals(0, outcome.errorCount(RETENTION + ": @RequiresRole"), outcome.toString());
  }

  // ── helpers: the JDK compiler into real directories ──

  private record Outcome(boolean success, List<Diagnostic<? extends JavaFileObject>> diagnostics) {

    long errorCount(String text) {
      return diagnostics.stream().filter(d -> d.getKind() == Diagnostic.Kind.ERROR
          && d.getMessage(Locale.ROOT).contains(text)).count();
    }

    @Override
    public String toString() {
      StringBuilder text = new StringBuilder("success=").append(success);
      diagnostics.forEach(d -> text.append("\n  ").append(d.getKind()).append(' ')
          .append(d.getMessage(Locale.ROOT)));
      return text.toString();
    }
  }

  private Path source(String pkg, String simpleName, String code) throws IOException {
    Path dir = Files.createDirectories(work.resolve("src").resolve(pkg));
    return Files.writeString(dir.resolve(simpleName + ".java"), code);
  }

  private Outcome compileToDirectories(List<Processor> processors, Path... sources) throws IOException {
    Path classes = Files.createDirectories(work.resolve("classes"));
    Path generated = Files.createDirectories(work.resolve("generated"));
    JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
    DiagnosticCollector<JavaFileObject> collector = new DiagnosticCollector<>();
    try (StandardJavaFileManager files =
             javac.getStandardFileManager(collector, Locale.ROOT, StandardCharsets.UTF_8)) {
      files.setLocationFromPaths(StandardLocation.CLASS_OUTPUT, List.of(classes));
      files.setLocationFromPaths(StandardLocation.SOURCE_OUTPUT, List.of(generated));
      JavaCompiler.CompilationTask task = javac.getTask(null, files, collector,
          List.of("-proc:full"), null, files.getJavaFileObjectsFromPaths(List.of(sources)));
      task.setProcessors(processors);
      boolean success = task.call();
      return new Outcome(success, List.copyOf(collector.getDiagnostics()));
    }
  }

  private static Processor lombokProcessor() {
    return ServiceLoader.load(Processor.class, SecuredProcessorWindowRulesTest.class.getClassLoader())
        .stream()
        .filter(provider -> provider.type().getName().equals(LOMBOK_PROCESSOR))
        .map(ServiceLoader.Provider::get)
        .findFirst()
        .orElseThrow(() -> new AssertionError("Lombok is not on the test class path"));
  }
}
