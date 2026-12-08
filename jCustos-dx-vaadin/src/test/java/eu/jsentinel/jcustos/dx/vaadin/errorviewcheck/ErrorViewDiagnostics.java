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
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.diagnostics.DiagnosticReportBuilder;
import eu.jsentinel.jcustos.dx.diagnostics.DiscoveredService;
import eu.jsentinel.jcustos.dx.diagnostics.DuplicateService;
import eu.jsentinel.jcustos.dx.diagnostics.MissingRecommendedService;
import eu.jsentinel.jcustos.dx.diagnostics.ServiceWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinSecurity;
import eu.jsentinel.jcustos.dx.vaadin.diagnostics.VaadinDiagnosticContributor;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;

import java.util.ArrayList;
import java.util.List;

/** Shared steps of the SB62 diagnostic tests. */
final class ErrorViewDiagnostics {

  private ErrorViewDiagnostics() {
  }

  /** Runs a bootstrap in {@code mode} and returns its findings, also when STRICT refuses to boot. */
  static List<JCustosBootstrapWarning> install(JCustosBootstrapMode mode) {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    try {
      return VaadinSecurity.bootstrap()
          .mode(mode)
          .authentication(FakeAuthenticationService.forType(String.class))
          .authorization(new FakeAuthorizationService<String>())
          .audit(a -> a.logging())
          .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class))
          .sessions(s -> s.subjectIdResolver(subject -> SubjectId.of("diag-subject")))
          .install()
          .warnings();
    } catch (JCustosBootstrapException strict) {
      return strict.warnings();
    }
  }

  /** The findings of {@link VaadinDiagnosticContributor} with the given code. */
  static List<ServiceWarning> contribute(String code) {
    List<ServiceWarning> warnings = new ArrayList<>();
    new VaadinDiagnosticContributor().contribute(new DiagnosticReportBuilder() {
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
        if (code.equals(warning.code())) {
          warnings.add(warning);
        }
        return this;
      }
    });
    return warnings;
  }

  /** The bootstrap findings with the given code. */
  static List<JCustosBootstrapWarning> withCode(List<JCustosBootstrapWarning> warnings,
                                                String code) {
    return warnings.stream().filter(w -> code.equals(w.code())).toList();
  }

  /** The severities of {@code findings}. */
  static List<Severity> severities(List<JCustosBootstrapWarning> findings) {
    return findings.stream().map(JCustosBootstrapWarning::severity).toList();
  }
}
