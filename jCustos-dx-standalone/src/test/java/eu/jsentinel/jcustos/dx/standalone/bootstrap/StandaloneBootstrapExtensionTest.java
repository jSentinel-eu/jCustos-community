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
package eu.jsentinel.jcustos.dx.standalone.bootstrap;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapExtension;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SA12-2-D1: {@code install()} of the standalone bootstrap hands its mode to every
 * registered {@link JCustosBootstrapExtension}, appends what the extension
 * reports and stops when it refuses. The extension is registered through a
 * temporary {@code META-INF/services} directory on the context class loader.
 */
@DisplayName("standalone bootstrap calls the bootstrap extensions")
class StandaloneBootstrapExtensionTest {

  @BeforeEach
  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  private static List<JCustosBootstrapWarning> installIn(JCustosBootstrapMode mode) {
    try {
      return StandaloneSecurity.bootstrap()
          .mode(mode)
          .authentication(FakeAuthenticationService.forType(String.class))
          .authorization(new FakeAuthorizationService<String>())
          .install()
          .warnings();
    } catch (JCustosBootstrapException strictGate) {
      // STRICT refuses on the community's own errors; the findings are the same list
      return strictGate.warnings();
    }
  }

  private static <T> T withExtensionRegistered(Path dir, java.util.function.Supplier<T> body)
      throws IOException {
    Path services = dir.resolve("META-INF/services");
    Files.createDirectories(services);
    Files.writeString(services.resolve(JCustosBootstrapExtension.class.getName()),
        ModeEchoBootstrapExtension.class.getName() + "\n");
    Thread thread = Thread.currentThread();
    ClassLoader previous = thread.getContextClassLoader();
    try (URLClassLoader loader = new URLClassLoader(new URL[] {dir.toUri().toURL()},
        StandaloneBootstrapExtensionTest.class.getClassLoader())) {
      thread.setContextClassLoader(loader);
      return body.get();
    } finally {
      thread.setContextClassLoader(previous);
    }
  }

  @Test
  @DisplayName("the extension learns the mode of the bootstrap and its finding reaches the runtime")
  void extensionLearnsTheMode(@TempDir Path dir) throws IOException {
    for (JCustosBootstrapMode mode : List.of(JCustosBootstrapMode.COMMUNITY_DEFAULTS,
        JCustosBootstrapMode.DEVELOPMENT, JCustosBootstrapMode.STRICT)) {
      reset();
      List<JCustosBootstrapWarning> warnings =
          withExtensionRegistered(dir, () -> installIn(mode));

      assertTrue(warnings.stream()
              .anyMatch(w -> w.code().equals(ModeEchoBootstrapExtension.SAW_PREFIX + mode)),
          mode + ": " + warnings);
    }
  }

  @Test
  @DisplayName("a refusing extension stops install() in a mode the community gate lets through")
  void refusalStopsTheStart(@TempDir Path dir) throws IOException {
    JCustosBootstrapException refused = withExtensionRegistered(dir, () ->
        assertThrows(JCustosBootstrapException.class, () -> StandaloneSecurity.bootstrap()
            .mode(JCustosBootstrapMode.PRODUCTION)
            .authentication(FakeAuthenticationService.forType(String.class))
            .authorization(new FakeAuthorizationService<String>())
            .install()));

    assertTrue(refused.warnings().stream()
            .anyMatch(w -> w.code().equals(ModeEchoBootstrapExtension.REFUSES_CODE)),
        refused.warnings().toString());
  }

  @Test
  @DisplayName("without a registered extension install() reports nothing of the kind")
  void noExtensionNoFinding() {
    List<JCustosBootstrapWarning> warnings = installIn(JCustosBootstrapMode.DEVELOPMENT);

    assertTrue(warnings.stream().noneMatch(w -> w.code().startsWith("test/extension-")
        || w.code().startsWith("bootstrap/extension-")), warnings.toString());
  }
}
