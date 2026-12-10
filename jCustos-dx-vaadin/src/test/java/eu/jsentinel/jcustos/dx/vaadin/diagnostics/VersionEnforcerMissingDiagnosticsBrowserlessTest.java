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
package eu.jsentinel.jcustos.dx.vaadin.diagnostics;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.dx.diagnostics.DiagnosticReportBuilder;
import eu.jsentinel.jcustos.dx.diagnostics.DiscoveredService;
import eu.jsentinel.jcustos.dx.diagnostics.DuplicateService;
import eu.jsentinel.jcustos.dx.diagnostics.MissingRecommendedService;
import eu.jsentinel.jcustos.dx.diagnostics.ServiceWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinJCustosBootstrap;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinSecurity;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.vaadin.VersionEnforcement;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.server.VaadinService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB91 (CWE-636, CWE-613): {@code vaadin/version-enforcer-missing} appears exactly when a
 * {@code JCustosVersionStore} is registered and the current {@code VaadinService} carries no
 * {@link VersionEnforcement} mark; the bootstrap does not raise it, but notes in the runtime
 * report that the store needs the listener. A real Vaadin service of the browserless
 * environment, real stores.
 */
@DisplayName("SB91 - vaadin/version-enforcer-missing only for a registered store without the enforcer")
class VersionEnforcerMissingDiagnosticsBrowserlessTest extends BrowserlessTest {

  @BeforeEach
  @AfterEach
  void resetSecurity() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
  }

  // ── VaadinDiagnosticContributor ────────────────────────────────

  @Test
  @DisplayName("contributor: no version store - no finding")
  void noStore_noFinding() {
    assertFalse(hasCode(contribute(), VaadinDiagnosticContributor.VERSION_ENFORCER_MISSING));
  }

  @Test
  @DisplayName("contributor: a version store, no enforcer on the service - the finding with message and fix")
  void storeWithoutEnforcer_finding() {
    JCustosServiceResolver.setJCustosVersionStore(new InMemoryJCustosVersionStore());

    ServiceWarning finding = contribute().stream()
        .filter(w -> VaadinDiagnosticContributor.VERSION_ENFORCER_MISSING.equals(w.code()))
        .findFirst().orElseThrow();

    assertEquals(VaadinDiagnosticContributor.VERSION_ENFORCER_MISSING_MESSAGE, finding.message());
    assertTrue(finding.suggestedFix().contains("VaadinJCustosStarter.serviceInit(event, LoginView.class)"),
        finding.suggestedFix());
  }

  @Test
  @DisplayName("contributor: a version store and the enforcer mark on the service - no finding")
  void storeWithEnforcer_noFinding() {
    JCustosServiceResolver.setJCustosVersionStore(new InMemoryJCustosVersionStore());
    VersionEnforcement.markRegistered(VaadinService.getCurrent());

    assertFalse(hasCode(contribute(), VaadinDiagnosticContributor.VERSION_ENFORCER_MISSING));
  }

  @Test
  @DisplayName("contributor: no current VaadinService - the rule stays silent")
  void noCurrentService_noFinding() {
    JCustosServiceResolver.setJCustosVersionStore(new InMemoryJCustosVersionStore());
    VaadinService service = VaadinService.getCurrent();
    VaadinService.setCurrent(null);
    try {
      assertFalse(hasCode(contribute(), VaadinDiagnosticContributor.VERSION_ENFORCER_MISSING));
    } finally {
      VaadinService.setCurrent(service);
    }
  }

  // ── bootstrap: hint, never the finding ─────────────────────────

  @Test
  @DisplayName("bootstrap: a version store without the enforcer - INFO hint in the runtime report, no finding")
  void bootstrap_storeWithoutEnforcer_infoHint() {
    List<JCustosBootstrapWarning> warnings = install(new InMemoryJCustosVersionStore());

    assertEquals(Optional.of(Severity.INFO),
        severityOf(warnings, VaadinDiagnosticContributor.VERSION_ENFORCEMENT_NEEDS_LISTENER));
    assertTrue(severityOf(warnings, VaadinDiagnosticContributor.VERSION_ENFORCER_MISSING).isEmpty(),
        "the starter runs after install() in the documented order");
  }

  @Test
  @DisplayName("bootstrap: the enforcer is already on the service - no hint")
  void bootstrap_storeWithEnforcer_noHint() {
    VersionEnforcement.markRegistered(VaadinService.getCurrent());

    List<JCustosBootstrapWarning> warnings = install(new InMemoryJCustosVersionStore());

    assertTrue(severityOf(warnings, VaadinDiagnosticContributor.VERSION_ENFORCEMENT_NEEDS_LISTENER).isEmpty());
  }

  @Test
  @DisplayName("bootstrap: no version store - no hint")
  void bootstrap_noStore_noHint() {
    List<JCustosBootstrapWarning> warnings = install(null);

    assertTrue(severityOf(warnings, VaadinDiagnosticContributor.VERSION_ENFORCEMENT_NEEDS_LISTENER).isEmpty());
  }

  // ── helpers ────────────────────────────────────────────────────

  private static List<JCustosBootstrapWarning> install(JCustosVersionStore store) {
    VaadinJCustosBootstrap bootstrap = VaadinSecurity.bootstrap()
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>());
    if (store != null) {
      bootstrap.sessions(s -> s.securityVersion(store)
          .subjectIdResolver(subject -> SubjectId.of("sb91-subject")));
    }
    return bootstrap.install().warnings();
  }

  private static Optional<Severity> severityOf(List<JCustosBootstrapWarning> warnings, String code) {
    return warnings.stream().filter(w -> code.equals(w.code()))
        .map(JCustosBootstrapWarning::severity).findFirst();
  }

  private static List<ServiceWarning> contribute() {
    Recorder recorder = new Recorder();
    new VaadinDiagnosticContributor().contribute(recorder);
    return recorder.warnings;
  }

  private static boolean hasCode(List<ServiceWarning> warnings, String code) {
    return warnings.stream().anyMatch(w -> code.equals(w.code()));
  }

  private static final class Recorder implements DiagnosticReportBuilder {
    final List<ServiceWarning> warnings = new ArrayList<>();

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
  }
}
