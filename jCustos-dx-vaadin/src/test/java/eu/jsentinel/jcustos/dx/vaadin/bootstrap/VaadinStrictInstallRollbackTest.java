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
package eu.jsentinel.jcustos.dx.vaadin.bootstrap;

import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStore;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.bruteforce.NoopLoginAttemptPolicy;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.vaadin.routes.SessionManagementContext;
import eu.jsentinel.jcustos.dx.vaadin.routes.VaadinRouteContext;
import eu.jsentinel.jcustos.logout.LogoutService;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL119 (CWE-665, CWE-636): a {@code VaadinSecurity.bootstrap().install()} that {@code STRICT}
 * refuses leaves the process-wide state of an earlier installation in force - the resolver's
 * services and flags as well as the Vaadin holders. Until 00.87.00 the refused configuration had
 * already switched deny-by-default off, the login throttling off and the audit to a no-op when
 * the gate threw. Real bootstraps, real services, real holders; no mocks.
 */
@DisplayName("VaadinSecurity.bootstrap() - a refused STRICT install() restores the state (SL119)")
class VaadinStrictInstallRollbackTest {

  /** Stands in for an error view; the route hint only stores the class. */
  @eu.jsentinel.jcustos.dx.vaadin.errorviewcheck.ScopedErrorViewFilter.Scoped
  @com.vaadin.flow.component.Tag(com.vaadin.flow.component.Tag.DIV)
  public static final class RefusedErrorView extends com.vaadin.flow.component.Component
      implements com.vaadin.flow.router.HasErrorParameter<SecurityException> {
    @Override
    public int setErrorParameter(com.vaadin.flow.router.BeforeEnterEvent event,
        com.vaadin.flow.router.ErrorParameter<SecurityException> parameter) {
      return com.svenruppert.dependencies.core.net.HttpStatus.FORBIDDEN.code();
    }
  }

  @BeforeEach
  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
    SessionManagementContext.reset();
    VaadinRouteContext.reset();
    VaadinSessionRevocation.useSessionStore(null);
    VaadinAuthenticationAssurance.reset();
    SubjectStores.reset();
  }

  @Test
  @DisplayName("a second STRICT start with weakened protections is refused and changes nothing")
  void refusedSecondStrictInstall_keepsTheFirstInstallationInForce() {
    SubjectStore subjects = new InMemorySubjectStore();
    VaadinSecurity.bootstrap()
        .mode(JCustosBootstrapMode.PRODUCTION)
        .denyByDefault(true)
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .audit(a -> a.logging())
        .logout(new SubjectClearingLogoutService<>(subjects, String.class))
        .loginRoute("first-login")
        .install();

    boolean throttlingDisabled = JCustosServiceResolver.isLoginThrottlingDisabled();
    JCustosAuditService audit = JCustosServiceResolver.findJCustosAuditService().orElseThrow();
    AuthenticationService<Object, Object> authentication =
        JCustosServiceResolver.<Object, Object>findAuthenticationService().orElseThrow();
    LogoutService logout = JCustosServiceResolver.findLogoutService().orElseThrow();
    SubjectStore subjectStore = SubjectStores.subjectStore();
    assertTrue(JCustosServiceResolver.isDenyByDefault());
    assertFalse(throttlingDisabled);

    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class, () ->
        VaadinSecurity.bootstrap()
            .mode(JCustosBootstrapMode.STRICT)
            .denyByDefault(false)
            .authentication(FakeAuthenticationService.forType(String.class))
            .authorization(new FakeAuthorizationService<String>())
            .bruteForce(new NoopLoginAttemptPolicy())
            .audit(a -> a.securityAuditService(NoopJCustosAuditService.INSTANCE))
            .logout(new SubjectClearingLogoutService<>(subjects, String.class))
            .loginRoute("refused-login")
            .sessions(s -> s.storeBacked(new InMemorySessionStore()))
            .errorView(RefusedErrorView.class)
            .afterLoginRoute("refused-home")
            .install());

    Set<String> codes = refused.warnings().stream()
        .map(JCustosBootstrapWarning::code)
        .collect(Collectors.toSet());
    assertTrue(codes.containsAll(Set.of("authorization/allow-by-omission",
        "bruteforce/noop-policy")), codes.toString());

    assertTrue(JCustosServiceResolver.isDenyByDefault(),
        "deny-by-default of the first installation is in force");
    assertEquals(throttlingDisabled, JCustosServiceResolver.isLoginThrottlingDisabled());
    assertSame(audit, JCustosServiceResolver.findJCustosAuditService().orElseThrow(),
        "the audit service of the first installation is in force");
    assertSame(authentication, JCustosServiceResolver.findAuthenticationService().orElseThrow());
    assertSame(logout, JCustosServiceResolver.findLogoutService().orElseThrow());
    assertSame(subjectStore, SubjectStores.subjectStore());
    assertEquals("first-login", JCustosServiceResolver.loginRouteName());
    assertTrue(VaadinSessionRevocation.findSessionStore().isEmpty(),
        "the session store of the refused start is not left in the revocation check");
    assertTrue(VaadinRouteContext.errorView().isEmpty(), "no error view of the refused start");
    assertTrue(VaadinRouteContext.afterLoginRoute().isEmpty(),
        "no after-login route of the refused start");
    assertFalse(SessionManagementContext.isPublished());
  }

  @Test
  @DisplayName("route hints published before install() are put back, not cleared")
  void refusedInstall_restoresPreviouslyPublishedRouteHints() {
    VaadinRouteContext.publishAfterLoginRoute("home");
    InMemorySessionStore storeBefore = new InMemorySessionStore();
    VaadinSessionRevocation.useSessionStore(storeBefore);

    assertThrows(JCustosBootstrapException.class, () ->
        VaadinSecurity.bootstrap()
            .mode(JCustosBootstrapMode.STRICT)
            .authentication(FakeAuthenticationService.forType(String.class))
            .authorization(new FakeAuthorizationService<String>())
            .errorView(RefusedErrorView.class)
            .afterLoginRoute("home")
            .sessions(s -> s.storeBacked(storeBefore))
            .install());

    assertEquals("home", VaadinRouteContext.afterLoginRoute().orElseThrow());
    assertTrue(VaadinRouteContext.errorView().isEmpty());
    assertSame(storeBefore, VaadinSessionRevocation.findSessionStore().orElseThrow());
  }
}
