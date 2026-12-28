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
package eu.jsentinel.jcustos.propagation.processor;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.SimpleJavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.StandardLocation;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC069 (CWE-862, CWE-693): a class that carries {@code @Secured} and {@code @PropagateToken}
 * gets no unguarded {@code <Type>Propagating} wrapper; the compilation fails with
 * {@code propagation/secured-target}. Up to 00.86.00 the wrapper was written without a
 * diagnostic and ran every restricted method without the guard. Runs the real processor
 * in-process against in-memory sources.
 */
@DisplayName("PropagateTokenProcessor - @Secured classes get no unguarded wrapper (SC069)")
class SecuredPropagationCompositionTest {

  private static final String RULE = "propagation/secured-target";

  private record Compilation(boolean ok, List<Diagnostic<? extends JavaFileObject>> diagnostics,
                             Path generatedSources) {

    boolean generated(String relativePath) {
      return Files.exists(generatedSources.resolve(relativePath));
    }

    boolean reports(String text) {
      return diagnostics.stream()
          .filter(d -> d.getKind() == Diagnostic.Kind.ERROR)
          .anyMatch(d -> d.getMessage(Locale.ROOT).contains(text));
    }

    String errors() {
      return diagnostics.stream()
          .filter(d -> d.getKind() == Diagnostic.Kind.ERROR)
          .map(d -> d.getMessage(Locale.ROOT))
          .reduce("", (a, b) -> a + "\n" + b);
    }
  }

  @Test
  @DisplayName("(a) @Secured class with a @PropagateToken method: compile error, no wrapper")
  void securedClassWithAnnotatedMethodIsRefused() throws IOException {
    Compilation result = compile("p/DocumentService.java", """
        package p;
        import eu.jsentinel.jcustos.annotations.PropagateToken;
        import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
        import eu.jsentinel.jcustos.authorization.annotations.Secured;
        @Secured
        public class DocumentService {
          @RequiresPermission("doc:delete")
          @PropagateToken(strategy = "exchange", audience = "documents-api")
          public String delete(String id) { return "deleted " + id; }
        }
        """);
    assertFalse(result.ok(), "the combination must not compile");
    assertTrue(result.reports(RULE), "the error names the rule:" + result.errors());
    assertTrue(result.reports("p.DocumentService is @Secured"), result.errors());
    assertFalse(result.generated("p/DocumentServicePropagating.java"),
        "no unguarded wrapper may be written");
  }

  @Test
  @DisplayName("(e) @Secured and @PropagateToken both on the class are refused as well")
  void classLevelAnnotationsAreRefused() throws IOException {
    Compilation result = compile("p/OrderClient.java", """
        package p;
        import eu.jsentinel.jcustos.annotations.PropagateToken;
        import eu.jsentinel.jcustos.authorization.annotations.Secured;
        @PropagateToken(audience = "orders")
        @Secured
        public class OrderClient {
          public String fetch(String id) { return id; }
        }
        """);
    assertFalse(result.ok());
    assertTrue(result.reports(RULE), result.errors());
    assertFalse(result.generated("p/OrderClientPropagating.java"));
  }

  @Test
  @DisplayName("(f) a nested static @Secured class with a @PropagateToken method is refused")
  void nestedSecuredClassIsRefused() throws IOException {
    Compilation result = compile("p/Outer.java", """
        package p;
        import eu.jsentinel.jcustos.annotations.PropagateToken;
        import eu.jsentinel.jcustos.authorization.annotations.Secured;
        public class Outer {
          @Secured
          public static class Inner {
            @PropagateToken
            public String call() { return "x"; }
          }
        }
        """);
    assertFalse(result.ok());
    assertTrue(result.reports(RULE), result.errors());
    assertTrue(result.reports("p.Outer.Inner is @Secured"), result.errors());
    assertFalse(result.generated("p/InnerPropagating.java"));
  }

  @Test
  @DisplayName("(d) a class with @PropagateToken only still gets its wrapper, without the rule")
  void unsecuredClassKeepsItsWrapper() throws IOException {
    Compilation result = compile("p/Plain.java", """
        package p;
        import eu.jsentinel.jcustos.annotations.PropagateToken;
        public class Plain {
          @PropagateToken(audience = "svc")
          public String call() { return "x"; }
        }
        """);
    assertTrue(result.ok(), "a class without @Secured compiles:" + result.errors());
    assertFalse(result.reports(RULE));
    assertTrue(result.generated("p/PlainPropagating.java"));
  }

  @Test
  @DisplayName("an unannotated class beside a refused one keeps its wrapper; only the secured one is reported")
  void onlyTheSecuredClassIsReported() throws IOException {
    Compilation result = compile(List.of(
        source("p/Guarded.java", """
            package p;
            import eu.jsentinel.jcustos.annotations.PropagateToken;
            import eu.jsentinel.jcustos.authorization.annotations.Secured;
            @Secured
            public class Guarded {
              @PropagateToken
              public String call() { return "x"; }
            }
            """),
        source("p/Open.java", """
            package p;
            import eu.jsentinel.jcustos.annotations.PropagateToken;
            public class Open {
              @PropagateToken
              public String call() { return "x"; }
            }
            """)));
    assertFalse(result.ok());
    assertTrue(result.reports("p.Guarded is @Secured"), result.errors());
    assertFalse(result.reports("p.Open is @Secured"), result.errors());
    assertFalse(result.generated("p/GuardedPropagating.java"));
    assertTrue(result.generated("p/OpenPropagating.java"));
  }

  private static Compilation compile(String path, String text) throws IOException {
    return compile(List.of(source(path, text)));
  }

  private static JavaFileObject source(String path, String text) {
    return new SimpleJavaFileObject(URI.create("string:///" + path), JavaFileObject.Kind.SOURCE) {
      @Override
      public CharSequence getCharContent(boolean ignoreEncodingErrors) {
        return text;
      }
    };
  }

  private static Compilation compile(List<JavaFileObject> sources) throws IOException {
    JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
    assertNotNull(compiler, "a JDK (not just a JRE) is required to run the annotation processor test");
    Path out = Files.createTempDirectory("sc069-out");
    Path genSrc = Files.createTempDirectory("sc069-gen");
    DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
    try (StandardJavaFileManager fm = compiler.getStandardFileManager(diagnostics, null, null)) {
      fm.setLocationFromPaths(StandardLocation.CLASS_OUTPUT, List.of(out));
      fm.setLocationFromPaths(StandardLocation.SOURCE_OUTPUT, List.of(genSrc));
      JavaCompiler.CompilationTask task = compiler.getTask(null, fm, diagnostics,
          List.of("-classpath", System.getProperty("java.class.path")), null, sources);
      task.setProcessors(List.of(new PropagateTokenProcessor()));
      boolean ok = task.call();
      return new Compilation(ok, diagnostics.getDiagnostics(), genSrc);
    }
  }
}
