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
package eu.jsentinel.jcustos.dx.bootstrap;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.propagation.InMemoryTokenCredentialStore;
import eu.jsentinel.jcustos.credential.propagation.TokenCredential;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.dx.internal.AbstractJCustosBootstrap;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.logout.LogoutListener;
import eu.jsentinel.jcustos.logout.LogoutScope;
import eu.jsentinel.jcustos.logout.LogoutService;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER50 (CWE-392): with two {@link TokenCredentialStore} registrations through
 * {@code META-INF/services} and no {@code .propagation(p -> p.credentialStore(...))}, the
 * resolver refuses to pick one. Until 00.87.00 the bootstrap swallowed that and even STRICT
 * started with propagation silently inactive. Now the shared configuration pass reports
 * {@code propagation/credential-store-ambiguous} with both class names - WARNING, ERROR in
 * STRICT (ER50-D1, option a) - and leaves the store unset. The registrations are real: a
 * {@code META-INF/services} directory on a context class loader.
 */
@DisplayName("ER50: several registered TokenCredentialStores are reported, not swallowed")
class PropagationAmbiguousStoreTest {

  private static final String CODE = "propagation/credential-store-ambiguous";

  @TempDir
  Path services;

  @BeforeEach
  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("STRICT refuses the start with the finding naming both implementations")
  void strict_refusesTheStart() throws IOException {
    register(StoreA.class, StoreB.class);

    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> withRegistrations(() -> strictReady(JCustosBootstrapMode.STRICT).install()));

    JCustosBootstrapWarning finding = finding(refused.warnings());
    assertEquals(Severity.ERROR, finding.severity());
    assertEquals(List.of(finding), refused.warnings().stream()
            .filter(w -> w.severity() == Severity.ERROR).toList(),
        "only the ambiguity refuses the start: " + refused.warnings());
    assertTrue(finding.message().contains(StoreA.class.getName())
        && finding.message().contains(StoreB.class.getName()), finding.message());
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(value = JCustosBootstrapMode.class, names = "STRICT",
      mode = EnumSource.Mode.EXCLUDE)
  @DisplayName("outside STRICT: a WARNING naming both, and no store is set")
  void lenientModes_warnAndLeaveTheStoreUnset(JCustosBootstrapMode mode) throws IOException {
    register(StoreA.class, StoreB.class);

    JCustosRuntime runtime = withRegistrations(() -> new CommonPassBootstrap()
        .mode(mode)
        .install());

    JCustosBootstrapWarning finding = finding(runtime.warnings());
    assertEquals(Severity.WARNING, finding.severity());
    assertTrue(finding.message().contains(StoreA.class.getName())
        && finding.message().contains(StoreB.class.getName()), finding.message());
    assertTrue(runtime.services().stream()
            .noneMatch(s -> s.spi() == TokenCredentialStore.class),
        runtime.services().toString());
    // still ambiguous: the resolver keeps refusing to pick one
    assertThrows(IllegalStateException.class,
        () -> withRegistrations(JCustosServiceResolver::findTokenCredentialStore));
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(JCustosBootstrapMode.class)
  @DisplayName("an explicit .propagation(p -> p.credentialStore(...)) wins and is not reported")
  void explicitStore_isNotReported(JCustosBootstrapMode mode) throws IOException {
    register(StoreA.class, StoreB.class);
    TokenCredentialStore explicit = new InMemoryTokenCredentialStore();

    JCustosRuntime runtime = withRegistrations(() -> strictReady(mode)
        .propagation(p -> p.credentialStore(explicit))
        .install());

    assertTrue(runtime.warnings().stream().noneMatch(w -> CODE.equals(w.code())),
        runtime.warnings().toString());
    assertSame(explicit, JCustosServiceResolver.findTokenCredentialStore().orElseThrow());
  }

  @Test
  @DisplayName("a single registration is the SPI default and is not reported")
  void singleRegistration_isTheDefault() throws IOException {
    register(StoreA.class);

    JCustosRuntime runtime = withRegistrations(
        () -> strictReady(JCustosBootstrapMode.STRICT).install());

    assertTrue(runtime.warnings().stream().noneMatch(w -> CODE.equals(w.code())),
        runtime.warnings().toString());
    RegisteredJCustosService store = runtime.services().stream()
        .filter(s -> s.spi() == TokenCredentialStore.class).findFirst()
        .orElseThrow(() -> new AssertionError(runtime.services().toString()));
    assertEquals(StoreA.class, store.impl());
    assertEquals("spi-default", store.source());
  }

  // ── helpers ──────────────────────────────────────────────────────

  /** Everything else STRICT asks for is configured, so only the propagation can refuse it. */
  private static CommonPassBootstrap strictReady(JCustosBootstrapMode mode) {
    return new CommonPassBootstrap()
        .mode(mode)
        .denyByDefault(true)
        .logout(new QuietLogoutService())
        .audit(a -> a.logging());
  }

  private static JCustosBootstrapWarning finding(List<JCustosBootstrapWarning> warnings) {
    return warnings.stream().filter(w -> CODE.equals(w.code())).findFirst()
        .orElseThrow(() -> new AssertionError(CODE + " not reported: " + warnings));
  }

  private void register(Class<?>... providers) throws IOException {
    Path dir = Files.createDirectories(services.resolve("META-INF/services"));
    StringBuilder lines = new StringBuilder();
    for (Class<?> provider : providers) {
      lines.append(provider.getName()).append('\n');
    }
    Files.writeString(dir.resolve(TokenCredentialStore.class.getName()), lines);
  }

  private <T> T withRegistrations(Supplier<T> action) {
    Thread thread = Thread.currentThread();
    ClassLoader previous = thread.getContextClassLoader();
    try (URLClassLoader loader = new URLClassLoader(new URL[] {services.toUri().toURL()},
        PropagationAmbiguousStoreTest.class.getClassLoader())) {
      thread.setContextClassLoader(loader);
      return action.get();
    } catch (IOException e) {
      throw new AssertionError(e);
    } finally {
      thread.setContextClassLoader(previous);
    }
  }

  /** A token credential store, loaded by ServiceLoader through its public constructor. */
  public static class StoreA implements TokenCredentialStore {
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

  /** A second registration of the token credential store SPI. */
  public static final class StoreB extends StoreA {
  }

  /** A logout service that ends nothing; the configuration pass only has to see one. */
  private static final class QuietLogoutService implements LogoutService {
    @Override
    public void logout(SubjectId subjectId, LogoutScope scope) {
    }

    @Override
    public void addListener(LogoutListener listener) {
    }

    @Override
    public void removeListener(LogoutListener listener) {
    }
  }

  /** The shared configuration pass the adapters run, then the STRICT gate. */
  private static final class CommonPassBootstrap
      extends AbstractJCustosBootstrap<CommonPassBootstrap> {

    @Override
    public JCustosRuntime install() {
      List<RegisteredJCustosService> registered = new ArrayList<>();
      List<JCustosBootstrapWarning> warnings = new ArrayList<>();
      applyCommonConfiguration(AdapterKind.REST, registered, warnings);
      if (state.mode() == JCustosBootstrapMode.STRICT
          && warnings.stream().anyMatch(w -> w.severity() == Severity.ERROR)) {
        throw new JCustosBootstrapException(warnings);
      }
      return new JCustosRuntime(registered, warnings, state.mode());
    }
  }
}
