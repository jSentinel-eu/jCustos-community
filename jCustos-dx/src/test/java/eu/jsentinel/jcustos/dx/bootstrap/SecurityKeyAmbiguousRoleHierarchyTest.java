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
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.roles.InMemoryRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnConfigurationKeys;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnServices;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.dx.diagnostics.DiagnosticReportBuilder;
import eu.jsentinel.jcustos.dx.diagnostics.DiscoveredService;
import eu.jsentinel.jcustos.dx.diagnostics.DuplicateService;
import eu.jsentinel.jcustos.dx.diagnostics.MissingRecommendedService;
import eu.jsentinel.jcustos.dx.diagnostics.ServiceWarning;
import eu.jsentinel.jcustos.dx.diagnostics.WebAuthnDiagnosticContributor;
import eu.jsentinel.jcustos.dx.internal.AbstractJCustosBootstrap;
import eu.jsentinel.jcustos.dx.internal.SecurityKeyCheckInputs;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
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
import java.util.Set;
import java.util.function.Supplier;

import static eu.jsentinel.jcustos.dx.bootstrap.SecurityKeyFixtures.ORIGIN;
import static eu.jsentinel.jcustos.dx.bootstrap.SecurityKeyFixtures.RP_ID;
import static eu.jsentinel.jcustos.dx.bootstrap.SecurityKeyFixtures.adminHardwarePolicy;
import static eu.jsentinel.jcustos.dx.bootstrap.SecurityKeyFixtures.bundle;
import static eu.jsentinel.jcustos.dx.bootstrap.SecurityKeyFixtures.gatedPaths;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER32 (CWE-703, CWE-755): the security-key checks look up the role hierarchy. With two
 * {@link RoleHierarchy} registrations through {@code META-INF/services} the lookup throws;
 * until 00.87.00 that raw {@link IllegalStateException} escaped {@code install()} in every mode.
 * Now the shared configuration pass refuses the start in every mode with
 * {@code ambiguous-role-hierarchy}, and the diagnostics contributor names the ambiguity
 * instead of failing. The registrations are real: a {@code META-INF/services} directory on a
 * context class loader.
 */
@DisplayName("ER32: an ambiguous role hierarchy with security keys refuses the start in every mode")
class SecurityKeyAmbiguousRoleHierarchyTest {

  private static final SubjectIdResolver<String> SUBJECT_IDS = SubjectId::of;

  private static final WebAuthnConfigurationKeys NO_KEYS =
      new WebAuthnConfigurationKeys(name -> null, name -> null);

  @TempDir
  Path services;

  @BeforeEach
  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
    SecurityKeyCheckInputs.reset();
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(JCustosBootstrapMode.class)
  @DisplayName(".securityKeys(...) with two role hierarchies: JCustosBootstrapException, no raw exception")
  void securityKeys_withAmbiguousHierarchy_refuseTheStart(JCustosBootstrapMode mode)
      throws IOException {
    register(HierarchyA.class, HierarchyB.class);

    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> withRegistrations(() -> new CommonPassBootstrap()
            .mode(mode)
            .sessions(s -> s.securityVersion(new InMemoryJCustosVersionStore())
                .subjectIdResolver(SUBJECT_IDS))
            .securityKeys(cleanBundle(), k -> k.configurationKeys(NO_KEYS)
                .currentAssurance(Optional::empty))
            .install()));

    JCustosBootstrapWarning finding = refused.warnings().stream()
        .filter(w -> "ambiguous-role-hierarchy".equals(w.code())).findFirst()
        .orElseThrow(() -> new AssertionError(refused.warnings().toString()));
    assertEquals(Severity.ERROR, finding.severity());
    assertTrue(finding.message().contains(HierarchyA.class.getName())
        && finding.message().contains(HierarchyB.class.getName()), finding.message());
  }

  @Test
  @DisplayName("the WebAuthn contributor names an ambiguous role hierarchy instead of failing")
  void contributor_namesTheAmbiguity() throws IOException {
    WebAuthnServices.register(cleanBundle());
    register(HierarchyA.class, HierarchyB.class);

    List<ServiceWarning> warnings = withRegistrations(
        SecurityKeyAmbiguousRoleHierarchyTest::contribute);

    ServiceWarning finding = warnings.stream()
        .filter(w -> "ambiguous-role-hierarchy".equals(w.code())).findFirst()
        .orElseThrow(() -> new AssertionError(warnings.toString()));
    assertTrue(finding.message().contains(HierarchyA.class.getName()), finding.message());
  }

  // ── helpers ──────────────────────────────────────────────────────

  private static WebAuthnServices cleanBundle() {
    return bundle(RP_ID, Set.of(ORIGIN), adminHardwarePolicy(),
        new InMemoryWebAuthnCredentialStore(), new InMemorySecurityKeyAccountStateStore(),
        new InMemoryRoleAssignmentStore(), gatedPaths()).build();
  }

  private void register(Class<?>... providers) throws IOException {
    Path dir = Files.createDirectories(services.resolve("META-INF/services"));
    StringBuilder lines = new StringBuilder();
    for (Class<?> provider : providers) {
      lines.append(provider.getName()).append('\n');
    }
    Files.writeString(dir.resolve(RoleHierarchy.class.getName()), lines);
  }

  private <T> T withRegistrations(Supplier<T> action) {
    Thread thread = Thread.currentThread();
    ClassLoader previous = thread.getContextClassLoader();
    try (URLClassLoader loader = new URLClassLoader(new URL[] {services.toUri().toURL()},
        SecurityKeyAmbiguousRoleHierarchyTest.class.getClassLoader())) {
      thread.setContextClassLoader(loader);
      return action.get();
    } catch (IOException e) {
      throw new AssertionError(e);
    } finally {
      thread.setContextClassLoader(previous);
    }
  }

  private static List<ServiceWarning> contribute() {
    List<ServiceWarning> warnings = new ArrayList<>();
    new WebAuthnDiagnosticContributor().contribute(new DiagnosticReportBuilder() {
      @Override
      public DiagnosticReportBuilder addDiscovered(DiscoveredService entry) {
        return this;
      }

      @Override
      public DiagnosticReportBuilder addMissing(MissingRecommendedService entry) {
        return this;
      }

      @Override
      public DiagnosticReportBuilder addDuplicate(DuplicateService entry) {
        return this;
      }

      @Override
      public DiagnosticReportBuilder addWarning(ServiceWarning warning) {
        warnings.add(warning);
        return this;
      }
    });
    return warnings;
  }

  /** A role hierarchy without inheritance. */
  public static class HierarchyA implements RoleHierarchy {
    @Override
    public Set<RoleName> impliedRoles(RoleName held) {
      return Set.of(held);
    }
  }

  /** A second registration of the role hierarchy SPI. */
  public static final class HierarchyB extends HierarchyA {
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
