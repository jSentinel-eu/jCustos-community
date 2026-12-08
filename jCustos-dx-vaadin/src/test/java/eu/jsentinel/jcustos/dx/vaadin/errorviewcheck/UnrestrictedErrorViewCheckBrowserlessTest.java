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
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.vaadin.diagnostics.ErrorViewRestrictionCheck;
import eu.jsentinel.jcustos.dx.vaadin.diagnostics.VaadinDiagnosticContributor;
import eu.jsentinel.jcustos.dx.vaadin.errorviewcheck.ErrorViewFixtures.PlainErrorView;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.browserless.ViewPackages;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB62 counter-check: an error view in a layout without a restriction produces no finding,
 * in any mode.
 */
@DisplayName("SB62 - no diagnostic for an error view without a restriction")
@ViewPackages
class UnrestrictedErrorViewCheckBrowserlessTest extends BrowserlessTest {

  @BeforeEach
  @Override
  protected void initVaadinEnvironment() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    ScopedErrorViewFilter.reset();
    ScopedErrorViewFilter.enable(PlainErrorView.class);
    super.initVaadinEnvironment();
  }

  @AfterEach
  void cleanUp() {
    ScopedErrorViewFilter.reset();
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  @Test
  @DisplayName("check and contributor: nothing to report")
  void noFinding() {
    assertTrue(ErrorViewRestrictionCheck.check().getOrThrow().isEmpty());
    assertTrue(ErrorViewDiagnostics.contribute(VaadinDiagnosticContributor.ERROR_VIEW_RESTRICTED)
        .isEmpty());
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(JCustosBootstrapMode.class)
  @DisplayName("bootstrap: no vaadin/error-view-restricted in any mode")
  void bootstrap_noFinding(JCustosBootstrapMode mode) {
    assertTrue(ErrorViewDiagnostics.withCode(ErrorViewDiagnostics.install(mode),
        VaadinDiagnosticContributor.ERROR_VIEW_RESTRICTED).isEmpty());
  }
}
