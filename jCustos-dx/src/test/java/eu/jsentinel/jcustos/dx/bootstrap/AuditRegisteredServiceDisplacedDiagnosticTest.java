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
package eu.jsentinel.jcustos.dx.bootstrap;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.CompositeAuditService;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.dx.internal.AbstractJCustosBootstrap;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.Severity;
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
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL068 (CWE-778, CWE-684): {@code .audit(...)} with a selection method used to replace an
 * audit service registered through {@code META-INF/services} without a word. The bootstrap now
 * reports it as {@code audit/registered-service-displaced} - a WARNING, an ERROR in STRICT -
 * naming the displaced type. Passing the registered class explicitly, or no {@code .audit(...)}
 * at all, is not reported, and the resolver then holds the registered service. The registration
 * is a real services file on a real class loader. No mocks.
 */
@DisplayName("audit/registered-service-displaced (SL068)")
class AuditRegisteredServiceDisplacedDiagnosticTest {

  private static final String CODE = "audit/registered-service-displaced";

  @TempDir
  Path services;

  @BeforeEach
  void register() throws IOException {
    JCustosServiceResolver.resetAll();
    Path dir = Files.createDirectories(services.resolve("META-INF/services"));
    Files.writeString(dir.resolve(JCustosAuditService.class.getName()),
        RegisteredAuditService.class.getName() + "\n");
  }

  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("a composition displaces the registered service: exactly one WARNING naming it")
  void compositionIsReported() {
    JCustosRuntime runtime = withRegistrations(() -> new AuditOnlyBootstrap()
        .mode(JCustosBootstrapMode.DEVELOPMENT)
        .audit(a -> a.ringBuffer(16).logging())
        .install());

    List<JCustosBootstrapWarning> findings = findings(runtime.warnings());
    assertEquals(1, findings.size(), runtime.warnings().toString());
    assertEquals(Severity.WARNING, findings.getFirst().severity());
    assertTrue(findings.getFirst().message().contains(RegisteredAuditService.class.getName()),
        findings.getFirst().message());
    assertTrue(findings.getFirst().message().contains(CompositeAuditService.class.getName()),
        findings.getFirst().message());
    assertTrue(findings.getFirst().suggestedFix().contains(".securityAuditService(...)"),
        findings.getFirst().suggestedFix());
  }

  @Test
  @DisplayName("STRICT: the displacement is an ERROR and the start is refused")
  void strictRefusesTheStart() {
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> withRegistrations(() -> new AuditOnlyBootstrap()
            .mode(JCustosBootstrapMode.STRICT)
            .audit(a -> a.ringBuffer(16).logging())
            .install()));
    List<JCustosBootstrapWarning> findings = findings(refused.warnings());
    assertEquals(1, findings.size(), refused.warnings().toString());
    assertEquals(Severity.ERROR, findings.getFirst().severity());
  }

  @Test
  @DisplayName("no finding: the registered class passed explicitly through .securityAuditService(...)")
  void explicitRegisteredTypeIsNotReported() {
    RegisteredAuditService explicit = new RegisteredAuditService();
    JCustosRuntime runtime = withRegistrations(() -> new AuditOnlyBootstrap()
        .mode(JCustosBootstrapMode.STRICT)
        .audit(a -> a.securityAuditService(explicit))
        .install());
    assertTrue(findings(runtime.warnings()).isEmpty(), runtime.warnings().toString());
    assertEquals(explicit, JCustosServiceResolver.findJCustosAuditService().orElseThrow());
  }

  @Test
  @DisplayName("no finding: without .audit(...) the registered service takes effect")
  void withoutAuditTheRegisteredServiceWins() {
    JCustosRuntime runtime = withRegistrations(() -> {
      JCustosRuntime installed = new AuditOnlyBootstrap()
          .mode(JCustosBootstrapMode.STRICT)
          .install();
      assertInstanceOf(RegisteredAuditService.class,
          JCustosServiceResolver.findJCustosAuditService().orElseThrow());
      return installed;
    });
    assertTrue(findings(runtime.warnings()).isEmpty(), runtime.warnings().toString());
  }

  @Test
  @DisplayName("no finding: a composition without any registration")
  void compositionWithoutRegistrationIsNotReported() {
    JCustosRuntime runtime = new AuditOnlyBootstrap()
        .mode(JCustosBootstrapMode.STRICT)
        .audit(a -> a.ringBuffer(16).logging())
        .install();
    assertTrue(findings(runtime.warnings()).isEmpty(), runtime.warnings().toString());
  }

  private <T> T withRegistrations(Supplier<T> action) {
    Thread thread = Thread.currentThread();
    ClassLoader previous = thread.getContextClassLoader();
    try (URLClassLoader loader = new URLClassLoader(new URL[] {services.toUri().toURL()},
        AuditRegisteredServiceDisplacedDiagnosticTest.class.getClassLoader())) {
      thread.setContextClassLoader(loader);
      return action.get();
    } catch (IOException e) {
      throw new AssertionError(e);
    } finally {
      thread.setContextClassLoader(previous);
    }
  }

  private static List<JCustosBootstrapWarning> findings(List<JCustosBootstrapWarning> warnings) {
    return warnings.stream().filter(w -> CODE.equals(w.code())).toList();
  }

  /** The application's own audit service, registered through the services file of the test. */
  public static final class RegisteredAuditService implements JCustosAuditService {

    private final List<AuditEvent> events = new CopyOnWriteArrayList<>();

    /** Public for {@code ServiceLoader}. */
    public RegisteredAuditService() {
    }

    @Override
    public void publish(AuditEvent event) {
      events.add(event);
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.copyOf(events);
    }
  }

  /** Minimal adapter: audit wiring plus the STRICT error gate of the shipped adapters. */
  private static final class AuditOnlyBootstrap
      extends AbstractJCustosBootstrap<AuditOnlyBootstrap> {

    @Override
    public JCustosRuntime install() {
      List<RegisteredJCustosService> registered = new ArrayList<>();
      List<JCustosBootstrapWarning> warnings = new ArrayList<>();
      applyAuditConfiguration(registered, warnings);
      JCustosBootstrapMode mode = state.mode();
      if (mode == JCustosBootstrapMode.STRICT && warningsContainError(warnings)) {
        throw new JCustosBootstrapException(warnings);
      }
      return new JCustosRuntime(registered, warnings, mode);
    }
  }
}
