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
package eu.jsentinel.jcustos.dx.internal;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL068 with SL022/SL173: the check for a displaced registered audit service looks the
 * registrations up under the class loaders the resolver uses - the thread-context class loader
 * first, the class loader of jCustos when that finds nothing. Until the review of SL068 the
 * check asked the context class loader only, so a bootstrap on a thread whose context class
 * loader is the system or the platform loader missed a registration in {@code WEB-INF/lib} that
 * the resolver finds, and the displacement stayed silent. Real services files on real class
 * loaders. No mocks.
 */
@DisplayName("registered provider types under the resolver's class loaders (SL068)")
class RegisteredProviderTypesTest {

  @TempDir
  Path first;

  @TempDir
  Path second;

  @Test
  @DisplayName("a context loader that finds nothing falls back to jCustos's own loader")
  void platformContextLoaderFallsBackToOwnLoader() throws IOException {
    try (URLClassLoader own = registering(first, FirstAuditService.class)) {
      List<Class<? extends JCustosAuditService>> found =
          AbstractJCustosBootstrap.registeredProviderTypes(JCustosAuditService.class,
              ClassLoader.getPlatformClassLoader(), own);
      assertEquals(List.of(FirstAuditService.class), found);
    }
  }

  @Test
  @DisplayName("a null context loader (bootstrap loader) falls back as well")
  void nullContextLoaderFallsBackToOwnLoader() throws IOException {
    try (URLClassLoader own = registering(first, FirstAuditService.class)) {
      assertEquals(List.of(FirstAuditService.class),
          AbstractJCustosBootstrap.registeredProviderTypes(JCustosAuditService.class, null, own));
    }
  }

  @Test
  @DisplayName("a context loader that finds a registration wins; the own loader is not asked")
  void contextLoaderWins() throws IOException {
    try (URLClassLoader context = registering(first, FirstAuditService.class);
         URLClassLoader own = registering(second, SecondAuditService.class)) {
      assertEquals(List.of(FirstAuditService.class),
          AbstractJCustosBootstrap.registeredProviderTypes(JCustosAuditService.class, context,
              own));
    }
  }

  @Test
  @DisplayName("nothing registered under either loader: empty")
  void nothingRegistered() {
    assertTrue(AbstractJCustosBootstrap.registeredProviderTypes(JCustosAuditService.class,
        ClassLoader.getPlatformClassLoader(), RegisteredProviderTypesTest.class.getClassLoader())
        .stream().noneMatch(type -> type == FirstAuditService.class
            || type == SecondAuditService.class));
  }

  @Test
  @DisplayName("an unreadable services file yields empty instead of failing the start")
  void unreadableRegistrationIsEmpty() throws IOException {
    Path dir = Files.createDirectories(first.resolve("META-INF/services"));
    Files.writeString(dir.resolve(JCustosAuditService.class.getName()), "no.such.Type\n");
    try (URLClassLoader own = new URLClassLoader(new URL[] {first.toUri().toURL()},
        RegisteredProviderTypesTest.class.getClassLoader())) {
      assertEquals(List.of(), AbstractJCustosBootstrap.registeredProviderTypes(
          JCustosAuditService.class, ClassLoader.getPlatformClassLoader(), own));
    }
  }

  private static URLClassLoader registering(Path root, Class<?> provider) throws IOException {
    Path dir = Files.createDirectories(root.resolve("META-INF/services"));
    Files.writeString(dir.resolve(JCustosAuditService.class.getName()),
        provider.getName() + "\n");
    return new URLClassLoader(new URL[] {root.toUri().toURL()},
        RegisteredProviderTypesTest.class.getClassLoader());
  }

  /** A registered audit service; never instantiated by the lookup. */
  public static final class FirstAuditService implements JCustosAuditService {

    /** Public for {@code ServiceLoader}. */
    public FirstAuditService() {
    }

    @Override
    public void publish(AuditEvent event) {
      // not reached: the lookup reads provider types only
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.of();
    }
  }

  /** A second registered audit service under another loader. */
  public static final class SecondAuditService implements JCustosAuditService {

    /** Public for {@code ServiceLoader}. */
    public SecondAuditService() {
    }

    @Override
    public void publish(AuditEvent event) {
      // not reached: the lookup reads provider types only
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.of();
    }
  }
}
