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
package eu.jsentinel.jcustos.dx.vaadin.bootstrap;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.dx.vaadin.routes.SecureRouteDiscovery;
import eu.jsentinel.jcustos.logout.LogoutService;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.logout.vaadin.VaadinLogoutService;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB26 (CWE-613, CWE-684): a {@code VaadinLogoutService} without a {@code SubjectIdResolver}
 * and without a session store cannot log a subject out of all sessions. The bootstrap reports
 * {@code logout/all-sessions-ineffective} as a WARNING in every mode - never an ERROR, the
 * scope is optional - and stays silent as soon as either is configured.
 */
@DisplayName("SB26 - logout/all-sessions-ineffective: WARNING without resolver and store")
class LogoutAllSessionsFindingTest {

  private static final String CODE = VaadinJCustosBootstrapImpl.LOGOUT_ALL_SESSIONS_INEFFECTIVE;

  @BeforeEach
  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    VaadinSessionRevocation.useSessionStore(null);
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(value = JCustosBootstrapMode.class, names = {"STRICT"}, mode = EnumSource.Mode.EXCLUDE)
  @DisplayName("neither resolver nor store: WARNING, never an ERROR")
  void neitherResolverNorStore_warning(JCustosBootstrapMode mode) {
    Outcome outcome = install(mode, vaadinLogout(), b -> { });

    assertFalse(outcome.threw(), mode + " must install; got " + outcome.warnings());
    assertEquals(Optional.of(Severity.WARNING), outcome.severityOf(CODE), outcome.warnings().toString());
  }

  @Test
  @DisplayName("STRICT: the finding is a WARNING there as well")
  void strict_isAWarning() {
    Outcome outcome = install(JCustosBootstrapMode.STRICT, vaadinLogout(), b -> { });

    assertEquals(Optional.of(Severity.WARNING), outcome.severityOf(CODE), outcome.warnings().toString());
    assertFalse(outcome.errorCodes().contains(CODE));
  }

  @Test
  @DisplayName("with a SubjectIdResolver the finding is absent")
  void resolver_noFinding() {
    Outcome outcome = install(JCustosBootstrapMode.DEVELOPMENT, vaadinLogout(),
        b -> b.sessions(s -> s.subjectIdResolver(subject -> SubjectId.of("user-7"))));

    assertTrue(outcome.severityOf(CODE).isEmpty(), outcome.warnings().toString());
  }

  @Test
  @DisplayName("with a store-backed session inventory the finding is absent")
  void store_noFinding() {
    Outcome outcome = install(JCustosBootstrapMode.DEVELOPMENT, vaadinLogout(),
        b -> b.sessions(s -> s.storeBacked(new InMemorySessionStore())));

    assertTrue(outcome.severityOf(CODE).isEmpty(), outcome.warnings().toString());
  }

  @Test
  @DisplayName("another LogoutService is not judged: it ends sessions its own way")
  void otherLogoutService_noFinding() {
    Outcome outcome = install(JCustosBootstrapMode.DEVELOPMENT,
        new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class), b -> { });

    assertTrue(outcome.severityOf(CODE).isEmpty(), outcome.warnings().toString());
  }

  // ── helpers ────────────────────────────────────────────────────

  private static LogoutService vaadinLogout() {
    return new VaadinLogoutService<>(new InMemorySubjectStore(), String.class);
  }

  private record Outcome(List<JCustosBootstrapWarning> warnings, boolean threw) {
    Optional<Severity> severityOf(String code) {
      return warnings.stream().filter(w -> code.equals(w.code()))
          .map(JCustosBootstrapWarning::severity).findFirst();
    }

    List<String> errorCodes() {
      return warnings.stream().filter(w -> w.severity() == Severity.ERROR)
          .map(JCustosBootstrapWarning::code).toList();
    }
  }

  private static Outcome install(JCustosBootstrapMode mode, LogoutService logout,
                                 Consumer<VaadinJCustosBootstrap> extra) {
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    VaadinJCustosBootstrap bootstrap = VaadinSecurity.bootstrap()
        .mode(mode)
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .audit(a -> a.logging())
        .logout(logout)
        .denyByDefault(true)
        .discoverSecureRoutes(new NoRoutesDiscovery());
    extra.accept(bootstrap);
    try {
      return new Outcome(bootstrap.install().warnings(), false);
    } catch (JCustosBootstrapException strict) {
      return new Outcome(strict.warnings(), true);
    }
  }

  /** A discovery without findings - keeps the deny-by-default cross-check out of the picture. */
  private static final class NoRoutesDiscovery implements SecureRouteDiscovery {
    @Override
    public Stream<String> discoverPolicyNames() {
      return Stream.empty();
    }
  }
}
