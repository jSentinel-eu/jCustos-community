/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.dx.internal;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapExtension;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SA12-2-D1: the extension point through which an edition learns the mode of
 * the installing bootstrap. Real extensions, a real {@code ServiceLoader} over a
 * temporary {@code META-INF/services} directory; no mocks.
 */
@DisplayName("Bootstrap extensions — mode in, findings or refusal out")
class BootstrapExtensionsTest {

  private static final JCustosBootstrapWarning EARLIER = new JCustosBootstrapWarning(
      Severity.WARNING, "test/earlier", "an earlier finding", "none");

  /** An extension built from a function, for the cases a registration cannot express. */
  private record Extension(
      String id,
      java.util.function.Function<JCustosBootstrapExtension.Context,
          Result<List<JCustosBootstrapWarning>, List<JCustosBootstrapWarning>>> body)
      implements JCustosBootstrapExtension {

    @Override
    public Result<List<JCustosBootstrapWarning>, List<JCustosBootstrapWarning>> onInstall(
        Context context) {
      return body.apply(context);
    }
  }

  private static JCustosBootstrapWarning finding(Severity severity, String code) {
    return new JCustosBootstrapWarning(severity, code, code, "none");
  }

  private static List<JCustosBootstrapWarning> running() {
    List<JCustosBootstrapWarning> warnings = new ArrayList<>();
    warnings.add(EARLIER);
    return warnings;
  }

  private static List<String> codes(List<JCustosBootstrapWarning> warnings) {
    return warnings.stream().map(JCustosBootstrapWarning::code).toList();
  }

  @Test
  @DisplayName("an extension learns the mode and the findings so far, and its findings are appended")
  void extensionLearnsTheModeAndAddsFindings() {
    for (JCustosBootstrapMode mode : JCustosBootstrapMode.values()) {
      List<JCustosBootstrapExtension.Context> seen = new ArrayList<>();
      List<JCustosBootstrapWarning> warnings = running();

      BootstrapExtensions.apply(mode, warnings, List.of(new Extension("a", context -> {
        seen.add(context);
        return Result.success(List.of(finding(Severity.WARNING, "test/added")));
      })));

      assertEquals(1, seen.size());
      assertEquals(mode, seen.get(0).mode());
      assertEquals(List.of(EARLIER), seen.get(0).findings());
      assertEquals(List.of("test/earlier", "test/added"), codes(warnings), "mode " + mode);
    }
  }

  @Test
  @DisplayName("a refusal stops the start in every mode, after every extension has been heard")
  void refusalThrowsInEveryMode() {
    for (JCustosBootstrapMode mode : JCustosBootstrapMode.values()) {
      List<JCustosBootstrapWarning> warnings = running();
      List<String> called = new ArrayList<>();

      JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
          () -> BootstrapExtensions.apply(mode, warnings, List.of(
              new Extension("a-refuses", context -> {
                called.add("a");
                return Result.failure(List.of(finding(Severity.ERROR, "test/refused")));
              }),
              new Extension("b-adds", context -> {
                called.add("b");
                return Result.success(List.of(finding(Severity.INFO, "test/info")));
              }))));

      assertEquals(List.of("a", "b"), called, "mode " + mode);
      assertEquals(List.of("test/earlier", "test/refused", "test/info"),
          codes(refused.warnings()), "mode " + mode);
      assertTrue(refused.getMessage().contains("[test/refused]"), refused.getMessage());
    }
  }

  @Test
  @DisplayName("a refusal without findings is reported as bootstrap/extension-refused")
  void refusalWithoutFindingsIsNamed() {
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> BootstrapExtensions.apply(JCustosBootstrapMode.DEVELOPMENT, running(),
            List.of(new Extension("silent", context -> Result.failure(List.of())))));

    JCustosBootstrapWarning last = refused.warnings().get(refused.warnings().size() - 1);
    assertEquals(JCustosBootstrapExtension.REFUSED_CODE, last.code());
    assertEquals(Severity.ERROR, last.severity());
    assertTrue(last.message().contains("silent"), last.message());
  }

  @Test
  @DisplayName("an extension cannot remove or weaken the findings it is shown")
  void findingsCannotBeWeakened() {
    List<JCustosBootstrapWarning> warnings = running();

    BootstrapExtensions.apply(JCustosBootstrapMode.STRICT, warnings, List.of(
        new Extension("clears", context -> {
          context.findings().clear();
          return Result.success(List.of());
        })));

    assertEquals(EARLIER, warnings.get(0));
    assertEquals(JCustosBootstrapExtension.FAILED_CODE, warnings.get(1).code());
    assertEquals(Severity.ERROR, warnings.get(1).severity());
  }

  @Test
  @DisplayName("a throwing or silent extension is an error in PRODUCTION/STRICT, a warning otherwise, "
      + "and names only the class of the failure")
  void failingExtensionIsAFinding() {
    for (JCustosBootstrapMode mode : JCustosBootstrapMode.values()) {
      List<JCustosBootstrapWarning> warnings = running();

      BootstrapExtensions.apply(mode, warnings, List.of(
          new Extension("a-throws", context -> {
            throw new IllegalStateException("SECRET-IN-MESSAGE");
          }),
          new Extension("b-null", context -> null),
          new Extension("c-null-list", context -> Result.success(null)),
          new Extension("d-adds", context -> Result.success(List.of(
              finding(Severity.INFO, "test/info"))))));

      Severity expected = mode == JCustosBootstrapMode.PRODUCTION
          || mode == JCustosBootstrapMode.STRICT ? Severity.ERROR : Severity.WARNING;
      List<JCustosBootstrapWarning> failures = warnings.stream()
          .filter(w -> w.code().equals(JCustosBootstrapExtension.FAILED_CODE))
          .toList();
      assertEquals(3, failures.size(), warnings.toString());
      assertTrue(failures.stream().allMatch(w -> w.severity() == expected), "mode " + mode);
      assertTrue(failures.get(0).message().contains(IllegalStateException.class.getName()));
      assertTrue(warnings.stream().noneMatch(w -> w.message().contains("SECRET")));
      assertEquals("test/info", warnings.get(warnings.size() - 1).code(),
          "the extensions behind a broken one still run");
    }
  }

  @Test
  @DisplayName("extensions run in the order of their ids")
  void orderedById() {
    List<String> called = new ArrayList<>();
    BootstrapExtensions.apply(JCustosBootstrapMode.DEVELOPMENT, running(), List.of(
        new Extension("zeta", context -> {
          called.add("zeta");
          return Result.success(List.of());
        }),
        new Extension("alpha", context -> {
          called.add("alpha");
          return Result.success(List.of());
        })));

    assertEquals(List.of("alpha", "zeta"), called);
  }

  // ---- discovery through META-INF/services -------------------------------

  private static URLClassLoader registering(Path dir, String... providerNames) throws IOException {
    Path services = dir.resolve("META-INF/services");
    Files.createDirectories(services);
    Files.writeString(services.resolve(JCustosBootstrapExtension.class.getName()),
        String.join("\n", providerNames) + "\n");
    return new URLClassLoader(new URL[] {dir.toUri().toURL()},
        BootstrapExtensionsTest.class.getClassLoader());
  }

  private static void withContextLoader(ClassLoader loader, Runnable body) {
    Thread thread = Thread.currentThread();
    ClassLoader previous = thread.getContextClassLoader();
    thread.setContextClassLoader(loader);
    try {
      body.run();
    } finally {
      thread.setContextClassLoader(previous);
    }
  }

  @Test
  @DisplayName("a registered extension is discovered through the context class loader")
  void discoveredThroughTheContextClassLoader(@TempDir Path dir) throws IOException {
    try (URLClassLoader loader = registering(dir, ModeEchoBootstrapExtension.class.getName())) {
      List<JCustosBootstrapWarning> warnings = running();

      withContextLoader(loader, () ->
          BootstrapExtensions.apply(JCustosBootstrapMode.STRICT, warnings));

      assertEquals(List.of("test/earlier", ModeEchoBootstrapExtension.SAW_PREFIX + "STRICT"),
          codes(warnings));
      assertEquals("saw 1 findings", warnings.get(1).message());

      withContextLoader(loader, () -> {
        JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
            () -> BootstrapExtensions.apply(JCustosBootstrapMode.PRODUCTION, running()));
        assertTrue(codes(refused.warnings()).contains(ModeEchoBootstrapExtension.REFUSES_CODE));
      });
    }
  }

  @Test
  @DisplayName("a broken registration is a finding and does not hide the healthy one behind it")
  void brokenRegistrationIsReported(@TempDir Path dir) throws IOException {
    try (URLClassLoader loader = registering(dir,
        "eu.jsentinel.jcustos.dx.internal.NoSuchExtension",
        ModeEchoBootstrapExtension.class.getName())) {
      for (JCustosBootstrapMode mode
          : List.of(JCustosBootstrapMode.DEVELOPMENT, JCustosBootstrapMode.STRICT)) {
        List<JCustosBootstrapWarning> warnings = running();

        withContextLoader(loader, () -> BootstrapExtensions.apply(mode, warnings));

        List<JCustosBootstrapWarning> loadFailures = warnings.stream()
            .filter(w -> w.code().equals(JCustosBootstrapExtension.LOAD_FAILURE_CODE))
            .toList();
        assertEquals(1, loadFailures.size(), warnings.toString());
        assertEquals(mode == JCustosBootstrapMode.STRICT ? Severity.ERROR : Severity.WARNING,
            loadFailures.get(0).severity());
        assertTrue(codes(warnings).contains(ModeEchoBootstrapExtension.SAW_PREFIX + mode),
            warnings.toString());
      }
    }
  }

  @Test
  @DisplayName("a class reachable through both class loaders is called once")
  void sameClassThroughTwoLoadersOnce(@TempDir Path dir) throws IOException {
    try (URLClassLoader loader = registering(dir, ModeEchoBootstrapExtension.class.getName())) {
      List<JCustosBootstrapWarning> warnings = new ArrayList<>();

      List<JCustosBootstrapExtension> found = BootstrapExtensions.discover(
          List.of(loader, loader), JCustosBootstrapMode.DEVELOPMENT, warnings);

      assertEquals(1, found.size());
      assertEquals(List.of(), warnings);
    }
  }

  @Test
  @DisplayName("without a registration nothing changes")
  void noRegistrationNoChange() {
    List<JCustosBootstrapWarning> warnings = running();

    BootstrapExtensions.apply(JCustosBootstrapMode.STRICT, warnings);

    assertEquals(List.of(EARLIER), warnings);
  }
}
