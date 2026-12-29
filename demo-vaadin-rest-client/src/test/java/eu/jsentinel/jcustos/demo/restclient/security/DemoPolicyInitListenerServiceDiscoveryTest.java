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
package eu.jsentinel.jcustos.demo.restclient.security;

import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.roles.HasRoles;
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
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC116 (CWE-636, CWE-392), sibling in the REST client demo: {@link DemoPolicyInitListener}
 * requires exactly one registered {@link AuthenticationService} and {@link AuthorizationService}
 * and sets its once-guard only after the bootstrap was installed. Real class loaders as the
 * thread's context class loader change what {@code ServiceLoader} sees.
 */
@DisplayName("SC116 — the REST client demo's bootstrap requires exactly one service of each kind")
class DemoPolicyInitListenerServiceDiscoveryTest {

  private static final String SERVICES = "META-INF/services/";

  private ClassLoader original;

  @BeforeEach
  void remember() {
    original = Thread.currentThread().getContextClassLoader();
  }

  @AfterEach
  void restore() {
    Thread.currentThread().setContextClassLoader(original);
  }

  @Test
  @DisplayName("the shipped class path offers exactly one AuthenticationService")
  void shippedClassPathHasOneService() {
    assertNotNull(DemoPolicyInitListener.requireSingleService(AuthenticationService.class,
        "RestBackedAuthenticationService"));
  }

  @Test
  @DisplayName("a missing AuthenticationService is refused with the cause to check")
  void missingServiceIsRefused() {
    Thread.currentThread().setContextClassLoader(new HidingClassLoader(original,
        SERVICES + AuthenticationService.class.getName()));

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> DemoPolicyInitListener.requireSingleService(AuthenticationService.class,
            "RestBackedAuthenticationService"));

    assertTrue(refused.getMessage().contains("annotationProcessorPaths"), refused.getMessage());
  }

  @Test
  @DisplayName("two AuthorizationService implementations are refused instead of taking the first")
  void twoImplementationsAreRefused(@TempDir Path classpath) throws IOException {
    Path services = classpath.resolve(SERVICES + AuthorizationService.class.getName());
    Files.createDirectories(services.getParent());
    Files.writeString(services, SecondAuthorizationService.class.getName() + "\n");

    try (URLClassLoader second = new URLClassLoader(new URL[] {classpath.toUri().toURL()},
        original)) {
      Thread.currentThread().setContextClassLoader(second);

      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> DemoPolicyInitListener.requireSingleService(AuthorizationService.class,
              "RestBackedAuthorizationService"));

      assertTrue(refused.getMessage().contains("2 implementations of "
          + AuthorizationService.class.getName()), refused.getMessage());
    }
  }

  @Test
  @DisplayName("the once-guard is not set before the bootstrap was installed")
  void guardIsSetAfterSuccessOnly() throws IOException {
    String source = Files.readString(Path.of("src", "main", "java", "eu", "jsentinel", "jcustos",
        "demo", "restclient", "security", "DemoPolicyInitListener.java"));

    assertFalse(source.contains("compareAndSet(false, true)"), source.length() + " chars");
    assertFalse(source.contains(".findFirst()"), "no first-match lookup of a service");
  }

  /** Delegates to its parent but hides the named resources, as a build that dropped them. */
  private static final class HidingClassLoader extends ClassLoader {

    private final List<String> hidden;

    HidingClassLoader(ClassLoader parent, String... hidden) {
      super(parent);
      this.hidden = List.of(hidden);
    }

    @Override
    public Enumeration<URL> getResources(String name) throws IOException {
      return hidden.contains(name) ? Collections.emptyEnumeration() : super.getResources(name);
    }

    @Override
    public URL getResource(String name) {
      return hidden.contains(name) ? null : super.getResource(name);
    }
  }

  /** A second implementation, registered only through the test's class path directory. */
  public static final class SecondAuthorizationService implements AuthorizationService<Object> {

    /** ServiceLoader needs a public no-argument constructor. */
    public SecondAuthorizationService() {
    }

    @Override
    public HasRoles rolesFor(Object subject) {
      return List::of;
    }
  }
}
