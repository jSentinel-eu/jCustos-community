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
package eu.jsentinel.jcustos.demo.app.security.bootstrap;

import com.vaadin.browserless.BrowserlessTest;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.roles.HasRoles;
import eu.jsentinel.jcustos.demo.app.security.model.DemoUserDirectoryProvider;
import eu.jsentinel.jcustos.demo.app.security.services.DemoSessionStoreProvider;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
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
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC116 (CWE-636, CWE-392): {@link BootstrapServiceInitListener} of {@code demo-vaadin} refuses
 * to start without exactly one registered {@link AuthenticationService} and
 * {@link AuthorizationService}, names the service, and does not take a failed start for done.
 * The listener runs for real; what the class path offers is changed with real class loaders set
 * as the thread's context class loader: one that hides the generated {@code META-INF/services}
 * entry, and a {@link URLClassLoader} over a directory that registers a second implementation.
 */
@DisplayName("SC116 — the demo-vaadin bootstrap fails closed when its services are missing")
class BootstrapServiceInitListenerFailClosedTest extends BrowserlessTest {

  private static final String SERVICES = "META-INF/services/";

  private ClassLoader original;

  @BeforeEach
  void armBootstrap() throws Exception {
    original = Thread.currentThread().getContextClassLoader();
    System.setProperty("security.bootstrap.mode", "TRANSIENT_CONSOLE");
    resetStartGuards();
  }

  @AfterEach
  void restore() throws Exception {
    Thread.currentThread().setContextClassLoader(original);
    System.clearProperty("security.bootstrap.mode");
    resetStartGuards();
    DemoUserDirectoryProvider.reset();
  }

  @Test
  @DisplayName("without a registered AuthenticationService the start fails and names the service")
  void missingAuthenticationServiceFails() {
    IllegalStateException refused = startWith(new HidingClassLoader(original,
        SERVICES + AuthenticationService.class.getName()));

    assertTrue(refused.getMessage().contains(AuthenticationService.class.getName()),
        refused.getMessage());
    assertTrue(refused.getMessage().contains("MyAuthenticationService"), refused.getMessage());
    assertTrue(refused.getMessage().contains("annotationProcessorPaths"), refused.getMessage());
    assertTrue(refused.getMessage().contains("ServicesResourceTransformer"),
        refused.getMessage());
    assertFalse(JCustosServiceResolver.isDenyByDefault(),
        "the bootstrap did not run - and the start did not go on as if it had");
    assertTrue(VaadinSessionRevocation.findSessionStore().isEmpty(),
        "no session store was registered by a bootstrap that did not run");
  }

  @Test
  @DisplayName("without a registered AuthorizationService the start fails and names the service")
  void missingAuthorizationServiceFails() {
    IllegalStateException refused = startWith(new HidingClassLoader(original,
        SERVICES + AuthorizationService.class.getName()));

    assertTrue(refused.getMessage().contains(AuthorizationService.class.getName()),
        refused.getMessage());
    assertFalse(JCustosServiceResolver.isDenyByDefault());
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
  void failedStartIsRetried() throws Exception {
    startWith(new HidingClassLoader(original, SERVICES + AuthenticationService.class.getName()));
    assertFalse(done().get(), "a failed start must not set the once-guard");

    Thread.currentThread().setContextClassLoader(original);
    assertDoesNotThrow(() -> new BootstrapServiceInitListener().serviceInit(null));

    assertTrue(done().get(), "the successful start sets the once-guard");
    assertTrue(JCustosServiceResolver.isDenyByDefault(), "JS-SEC-085 is in force");
    assertSame(DemoSessionStoreProvider.sessionStore(),
        VaadinSessionRevocation.findSessionStore().orElseThrow(), "JS-SEC-131 is in force");
  }

  @Test
  @DisplayName("with the shipped class path the bootstrap runs and is fail-closed")
  void shippedClassPathStarts() throws Exception {
    assertDoesNotThrow(() -> new BootstrapServiceInitListener().serviceInit(null));

    assertTrue(done().get());
    assertTrue(JCustosServiceResolver.isDenyByDefault());
    assertTrue(VaadinSessionRevocation.findSessionStore().isPresent());
  }

  @Test
  @DisplayName("the listener source has no silent fallback when a service is missing")
  void noSilentFallbackInTheSource() throws IOException {
    String source = Files.readString(Path.of("src", "main", "java", "eu", "jsentinel", "jcustos",
        "demo", "app", "security", "bootstrap", "BootstrapServiceInitListener.java"));

    assertFalse(source.contains(".orElse(null)"), "no orElse(null) lookup of a service");
    assertFalse(source.contains("compareAndSet(false, true)"),
        "the once-guard must not be set before the bootstrap was installed");
    assertFalse(source.contains("not required for the demo to function"),
        "the misleading comment is gone");
  }

  // ── Helpers ────────────────────────────────────────────────────

  private static IllegalStateException startWith(ClassLoader loader) {
    Thread.currentThread().setContextClassLoader(loader);
    return assertThrows(IllegalStateException.class,
        () -> new BootstrapServiceInitListener().serviceInit(null));
  }

  private static void resetStartGuards() throws Exception {
    var wiring = BootstrapWiring.class.getDeclaredField("current");
    wiring.setAccessible(true);
    wiring.set(null, null);
    done().set(false);
    JCustosServiceResolver.resetAll();
    VaadinSessionRevocation.useSessionStore(null);
  }

  private static AtomicBoolean done() throws Exception {
    var field = BootstrapServiceInitListener.class.getDeclaredField("DX_BOOTSTRAP_DONE");
    field.setAccessible(true);
    return (AtomicBoolean) field.get(null);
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
