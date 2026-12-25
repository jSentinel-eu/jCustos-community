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
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.ServiceLoader;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC021 (CWE-696), sibling of the {@code @Secured} processor: the {@code <Type>Propagating}
 * wrapper is generated from the methods the class declares in the round in which it is
 * processed. A method Lombok inserts later is inherited without an override and runs without
 * the propagated header. The processor now reports it as a
 * {@code processing/method-added-after-wrapper} warning (decision SC021-D2). The cases run the
 * real Lombok processor; the order passed to the task is the order of
 * {@code <annotationProcessorPaths>}.
 */
@DisplayName("SC021 - a method added after the Propagating wrapper was generated is reported")
class PropagateTokenLateMemberProcessorTest {

  private static final String ADDED = "processing/method-added-after-wrapper";
  private static final String LOMBOK_PROCESSOR =
      "lombok.launch.AnnotationProcessorHider$AnnotationProcessor";

  private static final String GATEWAY = """
      package demo;
      import eu.jsentinel.jcustos.annotations.PropagateToken;
      @PropagateToken(audience = "orders")
      public class Gateway {
        @lombok.Setter private String endpoint;
        public String call() { return endpoint; }
      }
      """;

  private static final String CLIENT = """
      package demo;
      public class Client {
        public String fetch(String id) { return id; }
      }
      """;

  private static final String DELEGATING_GATEWAY = """
      package demo;
      import eu.jsentinel.jcustos.annotations.PropagateToken;
      @PropagateToken(audience = "orders")
      public class Gateway {
        @lombok.experimental.Delegate private final Client client = new Client();
        public String call() { return "called"; }
      }
      """;

  @TempDir
  Path work;

  @Test
  @DisplayName("Lombok after the processor: the setter is reported, the build still succeeds")
  void lombokAfterProcessor_setterIsReported() throws Exception {
    Outcome outcome = compile(false, GATEWAY);

    assertTrue(outcome.success(), outcome.toString());
    assertTrue(outcome.hasWarning(ADDED + ": Gateway#setEndpoint(java.lang.String) was added to "
        + "the class after its wrapper demo.GatewayPropagating had been generated"),
        outcome.toString());
    assertFalse(outcome.hasWarning(ADDED + ": Gateway#call()"), outcome.toString());
    assertEquals(1, outcome.warningCount(ADDED), "reported once: " + outcome);
    assertFalse(declaredMethods("demo.GatewayPropagating").contains("setEndpoint"));
  }

  @Test
  @DisplayName("Lombok before the processor: the setter is overridden and nothing is reported")
  void lombokBeforeProcessor_setterIsOverridden() throws Exception {
    Outcome outcome = compile(true, GATEWAY);

    assertTrue(outcome.success(), outcome.toString());
    assertFalse(outcome.hasWarning(ADDED), outcome.toString());
    assertTrue(declaredMethods("demo.GatewayPropagating").contains("setEndpoint"));
  }

  @Test
  @DisplayName("a delegate is reported in either order")
  void delegate_isReportedInEitherOrder() throws Exception {
    for (boolean lombokFirst : List.of(true, false)) {
      Outcome outcome = compile(lombokFirst, DELEGATING_GATEWAY);

      assertTrue(outcome.success(), outcome.toString());
      assertTrue(outcome.hasWarning(ADDED + ": Gateway#fetch(java.lang.String)"),
          "lombokFirst=" + lombokFirst + ": " + outcome);
    }
  }

  // ── helpers ──────────────────────────────────────────────────────

  private record Outcome(boolean success, List<Diagnostic<? extends JavaFileObject>> diagnostics) {
    boolean hasWarning(String text) {
      return warningCount(text) > 0;
    }

    long warningCount(String text) {
      return diagnostics.stream().filter(d -> (d.getKind() == Diagnostic.Kind.WARNING
          || d.getKind() == Diagnostic.Kind.MANDATORY_WARNING)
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

  /** The Lombok processor, discovered through the service file of the Lombok jar. */
  private static Processor lombokProcessor() {
    return ServiceLoader.load(Processor.class,
            PropagateTokenLateMemberProcessorTest.class.getClassLoader())
        .stream()
        .filter(provider -> provider.type().getName().equals(LOMBOK_PROCESSOR))
        .map(ServiceLoader.Provider::get)
        .findFirst()
        .orElseThrow(() -> new AssertionError("Lombok is not on the test class path"));
  }

  private Set<String> declaredMethods(String binaryName) throws Exception {
    try (URLClassLoader loader = new URLClassLoader(
        new URL[]{work.resolve("classes").toUri().toURL()},
        PropagateTokenLateMemberProcessorTest.class.getClassLoader())) {
      return Arrays.stream(Class.forName(binaryName, false, loader).getDeclaredMethods())
          .filter(method -> !method.isSynthetic())
          .map(Method::getName)
          .collect(Collectors.toSet());
    }
  }

  private Outcome compile(boolean lombokFirst, String code) throws IOException {
    Path run = Files.createTempDirectory(work, "run");
    Path sources = Files.createDirectories(run.resolve("src/demo"));
    Files.writeString(sources.resolve("Gateway.java"), code);
    Files.writeString(sources.resolve("Client.java"), CLIENT);
    Path classes = work.resolve("classes");
    if (Files.exists(classes)) {
      try (var paths = Files.walk(classes)) {
        for (Path path : paths.sorted((a, b) -> b.getNameCount() - a.getNameCount()).toList()) {
          Files.delete(path);
        }
      }
    }
    Files.createDirectories(classes);
    Path generated = Files.createDirectories(run.resolve("generated"));
    JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
    DiagnosticCollector<JavaFileObject> collector = new DiagnosticCollector<>();
    try (StandardJavaFileManager files =
             javac.getStandardFileManager(collector, Locale.ROOT, StandardCharsets.UTF_8)) {
      files.setLocationFromPaths(StandardLocation.CLASS_OUTPUT, List.of(classes));
      files.setLocationFromPaths(StandardLocation.SOURCE_OUTPUT, List.of(generated));
      JavaCompiler.CompilationTask task = javac.getTask(null, files, collector,
          List.of("-proc:full", "-classpath", System.getProperty("java.class.path")), null,
          files.getJavaFileObjectsFromPaths(List.of(
              sources.resolve("Gateway.java"), sources.resolve("Client.java"))));
      Processor processor = new PropagateTokenProcessor();
      task.setProcessors(lombokFirst
          ? List.of(lombokProcessor(), processor)
          : List.of(processor, lombokProcessor()));
      boolean success = task.call();
      return new Outcome(success, List.copyOf(collector.getDiagnostics()));
    }
  }
}
