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
package eu.jsentinel.jcustos.demo.skill.vaadin;

import com.vaadin.browserless.BrowserlessTest;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.roles.HasRoles;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.bootstrap.JCustosBootstrapInitListener;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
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
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL115 (CWE-636, CWE-392): the demo's {@link JCustosBootstrapInitListener} refuses to start
 * without exactly one registered {@link AuthenticationService} and {@link AuthorizationService},
 * names the service, and does not take a failed start for done. The listener runs for real;
 * what the class path offers is changed with real class loaders set as the thread's context
 * class loader: one that hides the generated {@code META-INF/services} entry, and a
 * {@link URLClassLoader} over a directory that registers a second implementation.
 */
@DisplayName("SL115 — the Vaadin bootstrap fails closed when its services are missing")
class BootstrapServiceDiscoveryBrowserlessTest extends BrowserlessTest {

  private static final String SERVICES = "META-INF/services/";

  private ClassLoader original;

  @BeforeAll
  static void isolateStorage() {
    TestDirectories.isolateStorage();
  }

  @BeforeEach
  void armBootstrap() {
    original = Thread.currentThread().getContextClassLoader();
    setDone(false);
    JCustosServiceResolver.resetAll();
  }

  @AfterEach
  void restore() {
    Thread.currentThread().setContextClassLoader(original);
    setDone(false);
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("without a registered AuthenticationService the start fails and names the service")
  void missingAuthenticationServiceFails() {
    IllegalStateException refused = startWith(new HidingClassLoader(original,
        SERVICES + AuthenticationService.class.getName()));

    assertTrue(refused.getMessage().contains(AuthenticationService.class.getName()),
        refused.getMessage());
    assertTrue(refused.getMessage().contains("annotationProcessorPaths"), refused.getMessage());
    assertTrue(refused.getMessage().contains("META-INF/services"), refused.getMessage());
    assertFalse(JCustosServiceResolver.isDenyByDefault(),
        "the chain did not run - and the start did not go on as if it had");
  }

  @Test
  @DisplayName("without a registered AuthorizationService the start fails and names the service")
  void missingAuthorizationServiceFails() {
    IllegalStateException refused = startWith(new HidingClassLoader(original,
        SERVICES + AuthorizationService.class.getName()));

    assertTrue(refused.getMessage().contains(AuthorizationService.class.getName()),
        refused.getMessage());
  }

  @Test
  @DisplayName("two registered AuthorizationService implementations are refused as ambiguous")
  void twoImplementationsAreRefused(@TempDir Path classpath) throws IOException {
    Path services = classpath.resolve(SERVICES + AuthorizationService.class.getName());
    Files.createDirectories(services.getParent());
    Files.writeString(services, SecondAuthorizationService.class.getName() + "\n");

    try (URLClassLoader second = new URLClassLoader(new URL[] {classpath.toUri().toURL()},
        original)) {
      IllegalStateException refused = startWith(second);

      assertTrue(refused.getMessage().contains("2 implementations of "
          + AuthorizationService.class.getName()), refused.getMessage());
      assertTrue(refused.getMessage().contains(SecondAuthorizationService.class.getName()),
          refused.getMessage());
    }
  }

  @Test
  @DisplayName("a failed start is not taken for done: once the entries are back the bootstrap runs")
  void failedStartIsRetried() {
    startWith(new HidingClassLoader(original, SERVICES + AuthenticationService.class.getName()));
    assertFalse(done(), "a failed start must not set the once-guard");

    Thread.currentThread().setContextClassLoader(original);
    assertDoesNotThrow(JCustosBootstrapInitListener::bootstrapOnce);

    assertTrue(done(), "the successful start sets the once-guard");
    assertTrue(JCustosServiceResolver.isDenyByDefault(),
        "the fail-closed settings of the chain are in force");
  }

  @Test
  @DisplayName("the listener source has no silent fallback when a service is missing")
  void noSilentFallbackInTheSource() throws IOException {
    String source = Files.readString(Path.of("src", "main", "java", "eu", "jsentinel", "jcustos",
        "demo", "skill", "vaadin", "security", "bootstrap", "JCustosBootstrapInitListener.java"));

    assertFalse(source.contains(".orElse(null)"), "no orElse(null) lookup of a service");
    assertFalse(source.contains("compareAndSet(false, true)"),
        "the once-guard must not be set before the chain was installed");
  }

  // ── Helpers ────────────────────────────────────────────────────

  private static IllegalStateException startWith(ClassLoader loader) {
    Thread.currentThread().setContextClassLoader(loader);
    return assertThrows(IllegalStateException.class, JCustosBootstrapInitListener::bootstrapOnce);
  }

  private static AtomicBoolean guard() {
    try {
      var field = JCustosBootstrapInitListener.class.getDeclaredField("DONE");
      field.setAccessible(true);
      return (AtomicBoolean) field.get(null);
    } catch (ReflectiveOperationException e) {
      throw new AssertionError("cannot read the bootstrap guard: " + e);
    }
  }

  private static boolean done() {
    return guard().get();
  }

  private static void setDone(boolean value) {
    guard().set(value);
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
