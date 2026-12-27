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
import java.util.List;
import java.util.Locale;

import static com.google.testing.compile.CompilationSubject.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL118 (CWE-862): the protection of a {@code @Secured} class lives in its generated wrapper
 * only, and the source class runs its restricted methods for every caller. A public
 * constructor of the source class is reported as {@code processing/source-class-instantiable}
 * - a warning by default, an error with {@code -Ajcustos.secured.strictConstruction=true}. A
 * {@code protected} constructor is not reported, and it becomes a {@code public} constructor
 * of the wrapper, so the wrapper stays instantiable from another package. Real compiler, real
 * processor.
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
}
