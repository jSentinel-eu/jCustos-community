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
package eu.jsentinel.jcustos.dx.rest.bootstrap;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.credential.propagation.TokenCredential;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.credential.propagation.rest.ThreadLocalTokenCredentialStore;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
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
import java.util.Optional;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER50 (CWE-392) through the real REST bootstrap: {@code jCustos-rest} registers its
 * {@link ThreadLocalTokenCredentialStore} through {@code META-INF/services}; a second adapter
 * module on the classpath (here a store registered on a context class loader, as the Vaadin
 * adapter's would be) makes the lookup ambiguous. STRICT refuses the start with
 * {@code propagation/credential-store-ambiguous}; until 00.87.00 it started with propagation
 * silently inactive.
 */
@DisplayName("ER50: RestSecurity reports a second registered TokenCredentialStore")
class RestPropagationAmbiguousStoreTest {

  private static final String CODE = "propagation/credential-store-ambiguous";

  @TempDir
  Path services;

  @BeforeEach
  @AfterEach
  void resetResolver() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("STRICT: JCustosBootstrapException naming the adapter's store and the second one")
  void strict_refusesTheStart() throws IOException {
    registerSecondStore();

    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> withRegistrations(() -> bootstrap(JCustosBootstrapMode.STRICT).install()));

    JCustosBootstrapWarning finding = finding(refused.warnings());
    assertEquals(Severity.ERROR, finding.severity());
    assertTrue(finding.message().contains(ThreadLocalTokenCredentialStore.class.getName())
            && finding.message().contains(SecondAdapterStore.class.getName()),
        finding.message());
  }

  @Test
  @DisplayName("DEVELOPMENT: starts with a WARNING; an explicit store is not reported")
  void development_warns_explicitStoreWins() throws IOException {
    registerSecondStore();

    JCustosRuntime runtime = withRegistrations(
        () -> bootstrap(JCustosBootstrapMode.DEVELOPMENT).install());
    assertEquals(Severity.WARNING, finding(runtime.warnings()).severity());

    JCustosServiceResolver.resetAll();
    TokenCredentialStore explicit = new ThreadLocalTokenCredentialStore();
    JCustosRuntime chosen = withRegistrations(() -> bootstrap(JCustosBootstrapMode.DEVELOPMENT)
        .propagation(p -> p.credentialStore(explicit))
        .install());
    assertTrue(chosen.warnings().stream().noneMatch(w -> CODE.equals(w.code())),
        chosen.warnings().toString());
  }

  // ── helpers ──────────────────────────────────────────────────────

  /** Authentication, authorisation and the subject resolver set, deny-by-default on. */
  private static RestJCustosBootstrap bootstrap(JCustosBootstrapMode mode) {
    return RestSecurity.bootstrap()
        .mode(mode)
        .denyByDefault(true)
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .subjectResolver(new NoSubject());
  }

  private static JCustosBootstrapWarning finding(List<JCustosBootstrapWarning> warnings) {
    return warnings.stream().filter(w -> CODE.equals(w.code())).findFirst()
        .orElseThrow(() -> new AssertionError(CODE + " not reported: " + warnings));
  }

  /** The adapter's own registration stays on the class path; this adds a second one. */
  private void registerSecondStore() throws IOException {
    Path dir = Files.createDirectories(services.resolve("META-INF/services"));
    Files.writeString(dir.resolve(TokenCredentialStore.class.getName()),
        SecondAdapterStore.class.getName() + "\n");
  }

  private <T> T withRegistrations(Supplier<T> action) {
    Thread thread = Thread.currentThread();
    ClassLoader previous = thread.getContextClassLoader();
    try (URLClassLoader loader = new URLClassLoader(new URL[] {services.toUri().toURL()},
        RestPropagationAmbiguousStoreTest.class.getClassLoader())) {
      thread.setContextClassLoader(loader);
      return action.get();
    } catch (IOException e) {
      throw new AssertionError(e);
    } finally {
      thread.setContextClassLoader(previous);
    }
  }

  private static final class NoSubject implements RestSubjectResolver {
    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return Optional.empty();
    }
  }

  /** The store a second adapter module registers; loaded by ServiceLoader. */
  public static final class SecondAdapterStore implements TokenCredentialStore {
    @Override
    public void bind(TokenCredential credential) {
    }

    @Override
    public Optional<TokenCredential> current() {
      return Optional.empty();
    }

    @Override
    public void clear() {
    }
  }
}
