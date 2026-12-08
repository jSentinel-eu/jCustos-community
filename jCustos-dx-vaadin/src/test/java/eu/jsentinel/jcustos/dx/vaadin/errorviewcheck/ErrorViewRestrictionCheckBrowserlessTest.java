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
package eu.jsentinel.jcustos.dx.vaadin.errorviewcheck;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.dx.diagnostics.ServiceWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.dx.vaadin.diagnostics.ErrorViewRestrictionCheck;
import eu.jsentinel.jcustos.dx.vaadin.diagnostics.ErrorViewRestrictionCheck.RestrictedErrorView;
import eu.jsentinel.jcustos.dx.vaadin.diagnostics.VaadinDiagnosticContributor;
import eu.jsentinel.jcustos.dx.vaadin.errorviewcheck.ErrorViewFixtures.AccessDeniedView;
import eu.jsentinel.jcustos.dx.vaadin.errorviewcheck.ErrorViewFixtures.AdminShell;
import eu.jsentinel.jcustos.dx.vaadin.errorviewcheck.ErrorViewFixtures.PlainErrorView;
import eu.jsentinel.jcustos.dx.vaadin.errorviewcheck.ErrorViewFixtures.StaffErrorView;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.browserless.ViewPackages;
import com.vaadin.flow.server.VaadinService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB62 (CWE-636, CWE-285): the start-up diagnostic for error views a restriction applies to.
 * An application error view in a restricted layout - or with a restriction of its own - is
 * never shown to a visitor that restriction denies; the authorisation listener aborts the
 * error navigation. The check reports each such error view, and the bootstrap carries the
 * severity: a warning, an error in STRICT and PRODUCTION.
 * <p>
 * Runs in the Browserless environment against a real route registry that holds the error
 * views of {@link ErrorViewFixtures}.
 */
@DisplayName("SB62 - diagnostics for an error view under a restriction")
@ViewPackages
class ErrorViewRestrictionCheckBrowserlessTest extends BrowserlessTest {

  @BeforeEach
  @Override
  protected void initVaadinEnvironment() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    ScopedErrorViewFilter.reset();
    ScopedErrorViewFilter.enable(AccessDeniedView.class, StaffErrorView.class, PlainErrorView.class);
    super.initVaadinEnvironment();
  }

  @AfterEach
  void cleanUp() {
    ScopedErrorViewFilter.reset();
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  @Test
  @DisplayName("check: the error view in the restricted shell and the restricted error view are reported, the plain one is not")
  void check_reportsTheRestrictedErrorViews() {
    List<RestrictedErrorView> restricted = ErrorViewRestrictionCheck.check().getOrThrow();

    assertEquals(List.of(
            new RestrictedErrorView(AccessDeniedView.class, List.of(AdminShell.class)),
            new RestrictedErrorView(StaffErrorView.class, List.of(StaffErrorView.class))),
        restricted);
  }

  @Test
  @DisplayName("check: the layout chain of an error view is its @ParentLayout chain")
  void check_followsTheParentLayoutChain() {
    List<RestrictedErrorView> restricted =
        ErrorViewRestrictionCheck.check(List.of(AccessDeniedView.class, PlainErrorView.class));

    assertEquals(1, restricted.size());
    assertEquals(List.of(AdminShell.class), restricted.get(0).restrictedBy(),
        "the restriction sits on the outer shell, two layouts up: InnerShell -> AdminShell");
  }

  @Test
  @DisplayName("check without a current VaadinService: a failure, no finding")
  void check_withoutService_isAFailure() {
    VaadinService service = VaadinService.getCurrent();
    VaadinService.setCurrent(null);
    try {
      assertTrue(ErrorViewRestrictionCheck.check().isFailure());
    } finally {
      VaadinService.setCurrent(service);
    }
  }

  @Test
  @DisplayName("contributor: vaadin/error-view-restricted once per restricted error view, naming it")
  void contributor_reportsEachRestrictedErrorView() {
    List<ServiceWarning> findings =
        ErrorViewDiagnostics.contribute(VaadinDiagnosticContributor.ERROR_VIEW_RESTRICTED);

    assertEquals(2, findings.size(), "one finding per restricted error view: " + findings);
    assertTrue(findings.get(0).message().contains(AccessDeniedView.class.getName()));
    assertTrue(findings.get(0).message().contains(AdminShell.class.getName()));
    assertTrue(findings.get(1).message().contains(StaffErrorView.class.getName()));
    assertTrue(findings.stream().noneMatch(f -> f.message().contains(PlainErrorView.class.getName())));
    assertEquals(VaadinDiagnosticContributor.ERROR_VIEW_RESTRICTED_FIX, findings.get(0).suggestedFix());
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(value = JCustosBootstrapMode.class, names = {"STRICT", "PRODUCTION"})
  @DisplayName("bootstrap: a restricted error view is an ERROR in STRICT and PRODUCTION")
  void bootstrap_strictAndProduction_error(JCustosBootstrapMode mode) {
    List<JCustosBootstrapWarning> findings = ErrorViewDiagnostics.withCode(
        ErrorViewDiagnostics.install(mode), VaadinDiagnosticContributor.ERROR_VIEW_RESTRICTED);

    assertEquals(List.of(Severity.ERROR, Severity.ERROR), ErrorViewDiagnostics.severities(findings));
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(value = JCustosBootstrapMode.class, names = {"COMMUNITY_DEFAULTS", "DEVELOPMENT"})
  @DisplayName("bootstrap: a restricted error view is a WARNING outside STRICT and PRODUCTION")
  void bootstrap_otherModes_warning(JCustosBootstrapMode mode) {
    List<JCustosBootstrapWarning> findings = ErrorViewDiagnostics.withCode(
        ErrorViewDiagnostics.install(mode), VaadinDiagnosticContributor.ERROR_VIEW_RESTRICTED);

    assertEquals(List.of(Severity.WARNING, Severity.WARNING),
        ErrorViewDiagnostics.severities(findings));
  }
}
