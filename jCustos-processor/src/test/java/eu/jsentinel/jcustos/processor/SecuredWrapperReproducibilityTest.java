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

import com.svenruppert.proxybuilder.annotations.GeneratedByProxyBuilder;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL122 (CWE-1104): the wrapper of a {@code @Secured} class depends on the source class and
 * the processor path only. The proxybuilder base processor wrote the wall-clock time of the
 * compilation and a stale version literal into the run-time retained
 * {@code @GeneratedByProxyBuilder} marker, so no two builds produced the same wrapper class
 * file. The fixture is compiled twice with the real {@code javac}, into two output
 * directories, more than a second apart; no mock is involved.
 */
@DisplayName("SecuredAnnotationProcessor — reproducible wrappers (SL122)")
class SecuredWrapperReproducibilityTest {

  private static final String SOURCE_FQN = "demo.repro.LedgerService";
  private static final String WRAPPER_FQN = SOURCE_FQN + "Secured";
  private static final String WRAPPER_PATH = WRAPPER_FQN.replace('.', '/');

  /** Longer than a second, so a time stamp of the compilation cannot coincide. */
  private static final long PAUSE_MILLIS = 1_100L;

  /** The proxybuilder version of the build, handed over by Surefire (see the POM). */
  private static final String POM_PROXYBUILDER_VERSION =
      System.getProperty("jcustos.test.proxybuilder.version");

  private static final String FIXTURE = String.join("\n",
      "package demo.repro;",
      "import eu.jsentinel.jcustos.authorization.annotations.Secured;",
      "import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;",
      "",
      "@Secured",
      "public class LedgerService {",
      "  protected LedgerService() {}",
      "  @RequiresPermission(\"ledger:close\")",
      "  public void close(String period) {}",
      "  public String name() { return \"ledger\"; }",
      "}",
      "");

  @TempDir
  Path dir;

  @Test
  @DisplayName("two compilations a second apart produce byte-identical wrapper sources and class files")
  void wrapperIsByteIdenticalAcrossBuilds() throws Exception {
    Path first = compile("first");
    Thread.sleep(PAUSE_MILLIS);
    Path second = compile("second");

    assertEquals(
        sha256(first.resolve("generated/" + WRAPPER_PATH + ".java")),
        sha256(second.resolve("generated/" + WRAPPER_PATH + ".java")),
        "the wrapper source differs between two builds of the same class");
    assertEquals(
        sha256(first.resolve("classes/" + WRAPPER_PATH + ".class")),
        sha256(second.resolve("classes/" + WRAPPER_PATH + ".class")),
        "the wrapper class file differs between two builds of the same class");
  }

  @Test
  @DisplayName("the marker names the proxybuilder version of the build and carries no time stamp")
  void markerCarriesTheBuildVersionAndNoDate() throws Exception {
    assertNotNull(POM_PROXYBUILDER_VERSION,
        "run through Maven: Surefire passes the POM property jcustos.test.proxybuilder.version");
    Path out = compile("marker");

    String source = Files.readString(
        out.resolve("generated/" + WRAPPER_PATH + ".java"), StandardCharsets.UTF_8);
    assertFalse(source.contains("date ="), "the wrapper source carries a date: " + source);
    assertTrue(source.contains("proxyBuilderVersion = \"" + POM_PROXYBUILDER_VERSION + "\""),
        "the wrapper source names another proxybuilder version: " + source);

    try (URLClassLoader loader = new URLClassLoader(
        new URL[] {out.resolve("classes").toUri().toURL()},
        SecuredWrapperReproducibilityTest.class.getClassLoader())) {
      Class<?> wrapper = Class.forName(WRAPPER_FQN, false, loader);
      GeneratedByProxyBuilder marker = wrapper.getAnnotation(GeneratedByProxyBuilder.class);
      assertNotNull(marker, "the wrapper carries no @GeneratedByProxyBuilder");
      assertEquals("", marker.date());
      assertEquals(POM_PROXYBUILDER_VERSION, marker.proxyBuilderVersion());
      assertEquals(SecuredAnnotationProcessor.class.getName(), marker.processor());
      assertEquals(SOURCE_FQN, marker.sourceClass());
    }
  }

  /** Compiles the fixture into {@code dir/<name>}; returns that directory. */
  private Path compile(String name) throws IOException {
    Path root = dir.resolve(name);
    Path sources = Files.createDirectories(root.resolve("src/demo/repro"));
    Path classes = Files.createDirectories(root.resolve("classes"));
    Path generated = Files.createDirectories(root.resolve("generated"));
    Path file = Files.writeString(sources.resolve("LedgerService.java"), FIXTURE,
        StandardCharsets.UTF_8);

    JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
    DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
    try (StandardJavaFileManager files =
             javac.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8)) {
      JavaCompiler.CompilationTask task = javac.getTask(null, files, diagnostics,
          List.of("-d", classes.toString(), "-s", generated.toString(), "-proc:full"),
          null, files.getJavaFileObjects(file));
      task.setProcessors(List.of(new SecuredAnnotationProcessor()));
      assertTrue(task.call(), "compilation failed: " + diagnostics.getDiagnostics());
    }
    return root;
  }

  private static String sha256(Path file) throws IOException, NoSuchAlgorithmException {
    return HexFormat.of().formatHex(
        MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file)));
  }
}
