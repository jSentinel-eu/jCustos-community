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

import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.StandardLocation;
import javax.tools.ToolProvider;
import java.io.File;
import java.io.IOException;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

import static eu.jsentinel.jcustos.processor.GeneratedWrapperHarness.call;
import static eu.jsentinel.jcustos.processor.GeneratedWrapperHarness.unbindSubject;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB44 (CWE-862, CWE-390, CWE-636): when the name of the {@code @Secured} wrapper is
 * already taken in the compilation, the javac filer refuses to create the wrapper source.
 * The proxybuilder base processor swallowed that refusal, the build stayed green, the
 * class holding the name was compiled in place of the wrapper - without the guards - and
 * the wrapper index still listed the methods as {@code secured}. Now the refusal is the
 * compile error {@code processing/wrapper-not-written} at the {@code @Secured} class, and
 * the class has no index row. The JDK compiler writes into real directories, as in a
 * build, and none of the cases relies on {@code -Xlint:processing}.
 */
@DisplayName("SB44 - a wrapper whose name is already taken fails the build")
class SecuredWrapperNotWrittenProcessorTest {

  private static final String DIAG = "processing/wrapper-not-written";
  private static final String INDEX_PATH = "META-INF/jcustos/generated-wrappers.idx";

  private static final String VAULT = """
      package demo;
      import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
      import eu.jsentinel.jcustos.authorization.annotations.Secured;
      @Secured public class Vault {
        @RequiresRole("ADMIN") public String open() { return "VAULT OPEN"; }
      }
      """;

  private static final String VAULT_SECURED_BY_HAND = """
      package demo;
      public class VaultSecured extends Vault { }
      """;

  private static final String LEDGER_V1 = """
      package demo;
      import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
      import eu.jsentinel.jcustos.authorization.annotations.Secured;
      @Secured public class Ledger {
        @PublicRoute public String read() { return "LEDGER"; }
      }
      """;

  private static final String LEDGER_V2 = """
      package demo;
      import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
      import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
      import eu.jsentinel.jcustos.authorization.annotations.Secured;
      @Secured public class Ledger {
        @PublicRoute public String read() { return "LEDGER"; }
        @RequiresRole("ADMIN") public String wipe() { return "LEDGER WIPED"; }
      }
      """;

  @TempDir
  Path work;

  @AfterEach
  void tearDown() {
    GeneratedWrapperHarness.resetServices();
  }

  // ── case 1: a hand-written class of the wrapper's name ────────────

  @Test
  @DisplayName("case 1: hand-written VaultSecured next to @Secured Vault - error at Vault, no index row")
  void handWrittenNamesake_failsTheBuild() throws IOException {
    Outcome outcome = compile(work.resolve("classes"), List.of(),
        source("Vault", VAULT), source("VaultSecured", VAULT_SECURED_BY_HAND));

    assertFalse(outcome.success(), outcome.toString());
    assertTrue(outcome.hasError(DIAG + ": the wrapper demo.VaultSecured for @Secured demo.Vault "
        + "could not be generated (a type of that name already exists"), outcome.toString());
    assertTrue(outcome.errorIn(DIAG, "Vault.java"), outcome.toString());
    assertEquals(List.of(), indexRows("Vault"),
        "a wrapper that was not written must not be listed as guarded");
  }

  @Test
  @DisplayName("case 1b: a foreign class of the wrapper's name on the class path is refused as well")
  void foreignNamesakeOnTheClassPath_failsTheBuild() throws IOException {
    Path library = work.resolve("library");
    Outcome first = compile(library, List.of(), source("Vault", plain(VAULT)),
        source("VaultSecured", VAULT_SECURED_BY_HAND));
    assertTrue(first.success(), first.toString());
    Files.delete(work.resolve("src/demo/VaultSecured.java"));

    Outcome outcome = compile(work.resolve("classes"), classPathWith(library),
        source("Vault", VAULT));

    assertFalse(outcome.success(), outcome.toString());
    assertTrue(outcome.hasError(DIAG + ": the wrapper demo.VaultSecured for @Secured demo.Vault"),
        outcome.toString());
    assertEquals(List.of(), indexRows("Vault"));
  }

  // ── case 2: a stale generated wrapper among the compiler inputs ───

  @Test
  @DisplayName("case 2: the wrapper of build 1 among the inputs of build 2 - error naming the stale wrapper, row of build 1 dropped")
  void staleGeneratedWrapperAmongTheInputs_failsTheBuild() throws IOException {
    Path classes = work.resolve("classes");
    Outcome first = compile(classes, List.of(), source("Ledger", LEDGER_V1));
    assertTrue(first.success(), first.toString());
    Path staleWrapper = work.resolve("generated/demo/LedgerSecured.java");
    assertTrue(Files.exists(staleWrapper), "build 1 must generate the wrapper");
    assertEquals(1, indexRows("Ledger").size(), "build 1 must index Ledger");

    // Build 2: generated sources treated as a source folder, without clean.
    Outcome outcome = compile(classes, List.of(), source("Ledger", LEDGER_V2), staleWrapper);

    assertFalse(outcome.success(), outcome.toString());
    assertTrue(outcome.hasError(DIAG + ": the wrapper demo.LedgerSecured for @Secured demo.Ledger "
        + "could not be generated (stale generated wrapper among the compiler inputs"),
        outcome.toString());
    assertTrue(outcome.errorIn(DIAG, "Ledger.java"), outcome.toString());
    assertEquals(List.of(), indexRows("Ledger"),
        "the row of build 1 must not survive a build whose wrapper was not written");
  }

  @Test
  @DisplayName("control: build 2 without clean, the wrapper of build 1 only on the class path - succeeds and guards wipe()")
  void wrapperOfAnEarlierBuildOnTheClassPath_isReplaced() throws Exception {
    Path classes = work.resolve("classes");
    Outcome first = compile(classes, List.of(), source("Ledger", LEDGER_V1));
    assertTrue(first.success(), first.toString());

    Outcome outcome = compile(classes, classPathWith(classes), source("Ledger", LEDGER_V2));

    assertTrue(outcome.success(), outcome.toString());
    assertEquals(Set.of("read", "wipe"), declaredMethods(classes, "demo.LedgerSecured"));
    assertEquals(List.of(row("Ledger", "LedgerSecured", "wipe")), indexRows("Ledger"));
  }

  // ── case 3: two @Secured classes with the same @ProxyName ─────────

  @Test
  @DisplayName("case 3: two @Secured classes with @ProxyName(\"Guard\") - error at the second, only the first indexed")
  void duplicateProxyName_failsTheBuild() throws IOException {
    Outcome outcome = compile(work.resolve("classes"), List.of(),
        source("Alpha", named("Alpha", "Guard", "alpha")),
        source("Beta", named("Beta", "Guard", "beta")));

    assertFalse(outcome.success(), outcome.toString());
    assertTrue(outcome.hasError(DIAG + ": the wrapper demo.Guard for @Secured demo.Beta could not "
        + "be generated (the wrapper of @Secured demo.Alpha in this compilation already has that "
        + "name"), outcome.toString());
    assertTrue(outcome.errorIn(DIAG, "Beta.java"), outcome.toString());
    assertFalse(outcome.errorIn(DIAG, "Alpha.java"), outcome.toString());
    assertEquals(List.of(), indexRows("Beta"));
    assertEquals(List.of(row("Alpha", "Guard", "alpha")), indexRows("Alpha"));
  }

  // ── case 4 and 5: the control case ────────────────────────────────

  @Test
  @DisplayName("case 4: a plain @Secured class and one with @ProxyName compile; each row names the wrapper written")
  void controlCase_indexNamesTheWrittenWrapper() throws Exception {
    Path classes = work.resolve("classes");
    Outcome outcome = compile(classes, List.of(), source("Vault", VAULT),
        source("Alpha", named("Alpha", "{Original}Guarded", "alpha")));

    assertTrue(outcome.success(), outcome.toString());
    assertFalse(outcome.hasError(DIAG), outcome.toString());
    assertEquals(List.of(row("Vault", "VaultSecured", "open")), indexRows("Vault"));
    assertEquals(List.of(row("Alpha", "AlphaGuarded", "alpha")), indexRows("Alpha"));
    assertTrue(declaredMethods(classes, "demo.VaultSecured").contains("open"));
    assertTrue(declaredMethods(classes, "demo.AlphaGuarded").contains("alpha"));
  }

  @Test
  @DisplayName("case 5: the control wrapper denies open() to a caller without a subject")
  void controlCase_wrapperDeniesAnAnonymousCaller() {
    GeneratedWrapperHarness.installServices();
    GeneratedWrapperHarness harness = GeneratedWrapperHarness.compile(
        JavaFileObjects.forSourceString("demo.Vault", VAULT));
    Object vault = harness.newWrapper("demo.Vault");

    unbindSubject();
    assertThrows(AccessDeniedException.class, () -> call(vault, "open"));
  }

  // ── helpers ──────────────────────────────────────────────────────

  /** {@code source} without the {@code @Secured} annotation, so no processor runs on it. */
  private static String plain(String source) {
    return source.replace("@Secured public", "public");
  }

  /** A {@code @Secured} class {@code demo.<simpleName>} with {@code @ProxyName(<proxyName>)}. */
  private static String named(String simpleName, String proxyName, String method) {
    return """
        package demo;
        import com.svenruppert.proxybuilder.annotations.ProxyName;
        import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
        import eu.jsentinel.jcustos.authorization.annotations.Secured;
        @Secured @ProxyName("%s") public class %s {
          @RequiresRole("ADMIN") public String %s() { return "%s"; }
        }
        """.formatted(proxyName, simpleName, method, method);
  }

  private static String row(String source, String wrapper, String methods) {
    return "demo." + source + ":demo." + wrapper + ":proxybuilder:"
        + SecuredAnnotationProcessor.proxyBuilderVersion() + ":" + methods + ":secured";
  }

  private List<String> classPathWith(Path directory) {
    return List.of("-classpath",
        System.getProperty("java.class.path") + File.pathSeparator + directory);
  }

  private record Outcome(boolean success, List<Diagnostic<? extends JavaFileObject>> diagnostics) {
    boolean hasError(String text) {
      return diagnostics.stream().anyMatch(d -> d.getKind() == Diagnostic.Kind.ERROR
          && d.getMessage(Locale.ROOT).contains(text));
    }

    /** Whether an error containing {@code text} is reported in the file {@code fileName}. */
    boolean errorIn(String text, String fileName) {
      return diagnostics.stream().anyMatch(d -> d.getKind() == Diagnostic.Kind.ERROR
          && d.getMessage(Locale.ROOT).contains(text)
          && d.getSource() != null
          && d.getSource().toUri().getPath().endsWith("/" + fileName));
    }

    @Override
    public String toString() {
      StringBuilder text = new StringBuilder("success=").append(success);
      diagnostics.forEach(d -> text.append("\n  ").append(d.getKind()).append(' ')
          .append(d.getSource() == null ? "" : d.getSource().getName() + ": ")
          .append(d.getMessage(Locale.ROOT)));
      return text.toString();
    }
  }

  private Path source(String simpleName, String code) throws IOException {
    Path dir = Files.createDirectories(work.resolve("src/demo"));
    return Files.writeString(dir.resolve(simpleName + ".java"), code);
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

  /** The names of the methods {@code binaryName} in {@code classes} declares itself. */
  private static Set<String> declaredMethods(Path classes, String binaryName) throws Exception {
    try (URLClassLoader loader = new URLClassLoader(new URL[]{classes.toUri().toURL()},
        SecuredWrapperNotWrittenProcessorTest.class.getClassLoader())) {
      return Arrays.stream(Class.forName(binaryName, false, loader).getDeclaredMethods())
          .filter(method -> !method.isSynthetic())
          .map(Method::getName)
          .filter(name -> !name.startsWith("jcustos"))
          .collect(Collectors.toSet());
    }
  }

  private Outcome compile(Path classes, List<String> options, Path... sources) throws IOException {
    Files.createDirectories(classes);
    Path generated = Files.createDirectories(work.resolve("generated"));
    List<String> arguments = new ArrayList<>(List.of("-proc:full"));
    arguments.addAll(options);
    JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
    DiagnosticCollector<JavaFileObject> collector = new DiagnosticCollector<>();
    try (StandardJavaFileManager files =
             javac.getStandardFileManager(collector, Locale.ROOT, StandardCharsets.UTF_8)) {
      files.setLocationFromPaths(StandardLocation.CLASS_OUTPUT, List.of(classes));
      files.setLocationFromPaths(StandardLocation.SOURCE_OUTPUT, List.of(generated));
      JavaCompiler.CompilationTask task = javac.getTask(null, files, collector, arguments, null,
          files.getJavaFileObjectsFromPaths(List.of(sources)));
      task.setProcessors(List.of(new SecuredAnnotationProcessor()));
      boolean success = task.call();
      return new Outcome(success, List.copyOf(collector.getDiagnostics()));
    }
  }
}
