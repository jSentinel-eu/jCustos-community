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
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;

import static com.google.testing.compile.CompilationSubject.assertThat;
import static eu.jsentinel.jcustos.processor.GeneratedWrapperHarness.call;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL118 (CWE-862): the protection of a {@code @Secured} class lives in its generated wrapper
 * only, and the source class runs its restricted methods for every caller. A public
 * constructor of the source class is reported as {@code processing/source-class-instantiable}
 * - a warning by default, an error with {@code -Ajcustos.secured.strictConstruction=true}. A
 * {@code protected} constructor is not reported, and it becomes a {@code public} constructor
 * of the wrapper, so the wrapper stays instantiable from another package. Real compiler, real
 * processor.
 *
 * <p>RF11: a {@code protected} constructor is no complete protection. Code in the same package
 * and an anonymous subclass from any package still create an unguarded instance; the tests pin
 * that residual risk, the constructor check that closes it, and that the diagnostic and the
 * documentation no longer promise more.</p>
 */
@DisplayName("SL118 - a @Secured class that can be instantiated without its wrapper is reported")
class SecuredSourceClassInstantiableTest {

  private static final String DIAG = SecuredAnnotationProcessor.DIAG_SOURCE_CLASS_INSTANTIABLE;
  private static final String STRICT =
      "-A" + SecuredAnnotationProcessor.OPTION_STRICT_CONSTRUCTION + "=true";

  private static JavaFileObject orderService(String constructor) {
    return JavaFileObjects.forSourceLines(
        "demo.OrderService",
        "package demo;",
        "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
        "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
        "",
        "@Secured",
        "public class OrderService {",
        constructor,
        "    @RequiresRole(\"ADMIN\")",
        "    public String purge() { return \"PURGED\"; }",
        "}");
  }

  /** Instantiates the wrapper from a different package, which needs a public constructor. */
  private static final JavaFileObject CLIENT_IN_OTHER_PACKAGE = JavaFileObjects.forSourceLines(
      "client.Client",
      "package client;",
      "public final class Client {",
      "  public static Object create() { return new demo.OrderServiceSecured(); }",
      "}");

  private static Compilation compile(List<String> options, JavaFileObject... sources) {
    return Compiler.javac()
        .withProcessors(new SecuredAnnotationProcessor())
        .withOptions(options)
        .compile(sources);
  }

  private static List<Diagnostic<? extends JavaFileObject>> diagnostics(
      List<Diagnostic<? extends JavaFileObject>> all) {
    return all.stream().filter(d -> d.getMessage(Locale.ROOT).startsWith(DIAG)).toList();
  }

  @Test
  @DisplayName("a declared public constructor is a warning at the constructor; the build stays green")
  void declaredPublicConstructor_warns() {
    Compilation result = compile(List.of(), orderService("    public OrderService() {}"));

    assertThat(result).succeeded();
    List<Diagnostic<? extends JavaFileObject>> found = diagnostics(result.warnings());
    assertEquals(1, found.size(), result.diagnostics().toString());
    String message = found.getFirst().getMessage(Locale.ROOT);
    assertTrue(message.contains("OrderService has a public constructor"), message);
    assertTrue(message.contains("Declare the constructors of the @Secured class protected"),
        message);
    // RF11: the advice names what a protected constructor leaves open.
    assertTrue(message.contains("A protected constructor keeps only code in other packages "
        + "from calling it"), message);
    assertTrue(message.contains("code in the same package and an anonymous subclass "
        + "(new OrderService() {}) still create an unguarded instance"), message);
    assertEquals(7, found.getFirst().getLineNumber(), "reported at the constructor");
  }

  @Test
  @DisplayName("the implicit default constructor of a public class is a warning too")
  void implicitDefaultConstructor_warns() {
    Compilation result = compile(List.of(), orderService(""));

    assertThat(result).succeeded();
    List<Diagnostic<? extends JavaFileObject>> found = diagnostics(result.warnings());
    assertEquals(1, found.size(), result.diagnostics().toString());
    assertTrue(found.getFirst().getMessage(Locale.ROOT)
        .contains("OrderService has a public implicit default constructor"));
  }

  @Test
  @DisplayName("with -Ajcustos.secured.strictConstruction=true the public constructor fails the build")
  void strictConstruction_turnsTheWarningIntoAnError() {
    Compilation result = compile(List.of(STRICT), orderService("    public OrderService() {}"));

    assertThat(result).failed();
    assertEquals(1, diagnostics(result.errors()).size(), result.diagnostics().toString());
    assertEquals(0, diagnostics(result.warnings()).size(), result.diagnostics().toString());
  }

  @Test
  @DisplayName("protected constructors: no report, and the wrapper's constructor is public")
  void protectedConstructor_noReportAndPublicWrapperConstructor() throws IOException {
    Compilation result = compile(List.of(STRICT),
        orderService("    protected OrderService() {}"), CLIENT_IN_OTHER_PACKAGE);

    assertThat(result).succeeded();
    assertEquals(List.of(), diagnostics(result.diagnostics()), result.diagnostics().toString());
    String wrapper = result.generatedSourceFile("demo.OrderServiceSecured").orElseThrow()
        .getCharContent(true).toString();
    assertTrue(wrapper.contains("public OrderServiceSecured()"), wrapper);
  }

  @Test
  @DisplayName("the strict option is declared, so javac does not report it as unrecognised")
  void strictOption_isSupported() {
    assertTrue(new SecuredAnnotationProcessor().getSupportedOptions()
        .contains(SecuredAnnotationProcessor.OPTION_STRICT_CONSTRUCTION));
  }

  // ── RF11: what a protected constructor leaves open ──────────────────

  /** Same package as the source class: may call the protected constructor directly. */
  private static final JavaFileObject NEIGHBOUR_IN_SAME_PACKAGE = JavaFileObjects.forSourceLines(
      "demo.Neighbour",
      "package demo;",
      "public final class Neighbour {",
      "  public static Object create() { return new OrderService(); }",
      "}");

  /** Another package: an anonymous subclass reaches the protected constructor. */
  private static final JavaFileObject SUBCLASS_IN_OTHER_PACKAGE = JavaFileObjects.forSourceLines(
      "client.Subclasser",
      "package client;",
      "public final class Subclasser {",
      "  public static Object create() { return new demo.OrderService() {}; }",
      "}");

  private static Object invokeStatic(GeneratedWrapperHarness harness, String binaryName)
      throws Throwable {
    try {
      return harness.load(binaryName).getMethod("create").invoke(null);
    } catch (InvocationTargetException e) {
      throw e.getCause();
    }
  }

  @Test
  @DisplayName("RF11 residual risk: same package and an anonymous subclass bypass a protected constructor without any report")
  void protectedConstructor_leavesSamePackageAndAnonymousSubclassOpen() throws Throwable {
    Compilation result = compile(List.of(STRICT), orderService("    protected OrderService() {}"),
        NEIGHBOUR_IN_SAME_PACKAGE, SUBCLASS_IN_OTHER_PACKAGE);

    // Compiles even with the strict option, and nothing reports either path.
    assertThat(result).succeeded();
    assertEquals(List.of(), diagnostics(result.diagnostics()), result.diagnostics().toString());

    // Both instances run the restricted method without any security context installed.
    GeneratedWrapperHarness harness =
        GeneratedWrapperHarness.of(GeneratedWrapperHarness.classFiles(result));
    Object neighbourInstance = invokeStatic(harness, "demo.Neighbour");
    Object anonymousInstance = invokeStatic(harness, "client.Subclasser");
    assertEquals("PURGED", call(neighbourInstance, "purge"));
    assertEquals("PURGED", call(anonymousInstance, "purge"));
  }

  @Test
  @DisplayName("RF11 constructor check: refusing every instance that is not the wrapper closes both paths")
  void instanceofCheckInTheConstructor_closesBothPaths() throws Throwable {
    Compilation result = compile(List.of(STRICT),
        orderService("    protected OrderService() {\n"
            + "        if (!(this instanceof OrderServiceSecured)) {\n"
            + "            throw new IllegalStateException(\"use OrderServiceSecured\");\n"
            + "        }\n"
            + "    }"),
        NEIGHBOUR_IN_SAME_PACKAGE, SUBCLASS_IN_OTHER_PACKAGE);
    assertThat(result).succeeded();

    GeneratedWrapperHarness harness =
        GeneratedWrapperHarness.of(GeneratedWrapperHarness.classFiles(result));
    assertInstanceOf(IllegalStateException.class,
        assertThrows(Throwable.class, () -> invokeStatic(harness, "demo.Neighbour")));
    assertInstanceOf(IllegalStateException.class,
        assertThrows(Throwable.class, () -> invokeStatic(harness, "client.Subclasser")));
    assertEquals("demo.OrderServiceSecured",
        harness.newWrapper("demo.OrderService").getClass().getName());
  }

  @Test
  @DisplayName("RF11 @WrappedBy + ProxyEnforcement.requireWrapped refuses direct instances, not anonymous subclasses")
  void requireWrapped_refusesDirectInstancesOnly() throws Throwable {
    Compilation result = compile(List.of(STRICT), JavaFileObjects.forSourceLines(
            "demo.OrderService",
            "package demo;",
            "import com.svenruppert.proxybuilder.annotations.ProxyEnforcement;",
            "import com.svenruppert.proxybuilder.annotations.WrappedBy;",
            "import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;",
            "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
            "",
            "@Secured",
            "@WrappedBy(OrderServiceSecured.class)",
            "public class OrderService {",
            "    protected OrderService() { ProxyEnforcement.requireWrapped(this); }",
            "    @RequiresRole(\"ADMIN\")",
            "    public String purge() { return \"PURGED\"; }",
            "}"),
        NEIGHBOUR_IN_SAME_PACKAGE, SUBCLASS_IN_OTHER_PACKAGE);
    assertThat(result).succeeded();

    GeneratedWrapperHarness harness =
        GeneratedWrapperHarness.of(GeneratedWrapperHarness.classFiles(result));
    assertInstanceOf(IllegalStateException.class,
        assertThrows(Throwable.class, () -> invokeStatic(harness, "demo.Neighbour")));
    // @WrappedBy is not @Inherited: the anonymous subclass carries no annotation and passes.
    assertEquals("PURGED", call(invokeStatic(harness, "client.Subclasser"), "purge"));
    assertEquals("demo.OrderServiceSecured",
        harness.newWrapper("demo.OrderService").getClass().getName());
  }

  // ── RF11: the documented guarantee ──────────────────────────────────

  /** The promise of the first SL118 release note: no instantiation past the wrapper. */
  private static final String OLD_HEADING =
      "cannot be registered or instantiated past their wrapper unnoticed";

  private static Path repositoryRoot() {
    for (Path dir = Path.of("").toAbsolutePath(); dir != null; dir = dir.getParent()) {
      if (Files.isRegularFile(dir.resolve("FEATURES.md"))
          && Files.isRegularFile(dir.resolve("RELEASE-NOTES-00.87.00.md"))) {
        return dir;
      }
    }
    throw new AssertionError("repository root (FEATURES.md, RELEASE-NOTES-00.87.00.md) not found "
        + "above " + Path.of("").toAbsolutePath());
  }

  private static String flat(Path file) throws IOException {
    return String.join(" ", Files.readString(file, StandardCharsets.UTF_8)
        .replace("*", " ").split("\\s+"));
  }

  @Test
  @DisplayName("RF11 the release note, README, Secured Javadoc and setup guide name the remaining paths")
  void documentation_namesTheRemainingPaths() throws IOException {
    Path root = repositoryRoot();
    // The per-item text moved into the companion file; both together are the release note.
    String releaseNotes = flat(root.resolve("RELEASE-NOTES-00.87.00.md")) + " "
        + flat(root.resolve("RELEASE-NOTES-00.87.00-DETAILS.md"));
    assertFalse(releaseNotes.contains(OLD_HEADING), "RELEASE-NOTES-00.87.00(-DETAILS).md still promises "
        + "that @Secured classes cannot be instantiated past their wrapper");
    assertTrue(releaseNotes.contains("same package"), "the release note does not name the same-package path");
    assertTrue(releaseNotes.contains("anonymous subclass"),
        "the release note does not name the anonymous-subclass path");
    for (String page : List.of("README.md",
        "docs/dx/5-minute-setup-standalone.md",
        "jCustos-core/src/main/java/eu/jsentinel/jcustos/authorization/annotations/Secured.java")) {
      String text = flat(root.resolve(page));
      assertTrue(text.contains("same package"), page + " does not name the same-package path");
      assertTrue(text.contains("anonymous subclass"),
          page + " does not name the anonymous-subclass path");
    }
  }
}
