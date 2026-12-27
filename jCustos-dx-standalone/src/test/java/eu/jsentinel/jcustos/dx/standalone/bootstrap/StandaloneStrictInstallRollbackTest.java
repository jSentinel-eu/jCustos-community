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
package eu.jsentinel.jcustos.dx.standalone.bootstrap;

import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.NoopLoginAttemptPolicy;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.logout.LogoutService;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL119 (CWE-665, CWE-636): a {@code StandaloneSecurity.bootstrap().install()} that
 * {@code STRICT} refuses leaves the process-wide state of an earlier, correct installation in
 * force. Until 00.87.00 the refused configuration had already replaced deny-by-default, the
 * login throttling and the audit service when the gate threw. Real bootstraps, real services,
 * real holders; no mocks.
 */
@DisplayName("StandaloneSecurity.bootstrap() - a refused STRICT install() restores the state (SL119)")
class StandaloneStrictInstallRollbackTest {

  @BeforeEach
  @AfterEach
  void resetHolders() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    StandaloneThreadPropagationContext.reset();
    StandaloneInteractiveLoginContext.reset();
  }

  @Test
  @DisplayName("a second STRICT start with weakened protections is refused and changes nothing")
  void refusedSecondStrictInstall_keepsTheFirstInstallationInForce() {
    StandaloneSecurity.bootstrap()
        .mode(JCustosBootstrapMode.STRICT)
        .denyByDefault(true)
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .audit(a -> a.logging())
        .logout(new SubjectClearingLogoutService<>(SubjectStores.subjectStore(), String.class))
        .install();

    boolean denyByDefault = JCustosServiceResolver.isDenyByDefault();
    boolean throttlingDisabled = JCustosServiceResolver.isLoginThrottlingDisabled();
    Optional<LoginAttemptPolicy> policy = JCustosServiceResolver.findLoginAttemptPolicy();
    Optional<JCustosAuditService> audit = JCustosServiceResolver.findJCustosAuditService();
    Optional<AuthenticationService<Object, Object>> authentication =
        JCustosServiceResolver.findAuthenticationService();
    Optional<AuthorizationService<Object>> authorization =
        JCustosServiceResolver.findAuthorizationService();
    Optional<LogoutService> logout = JCustosServiceResolver.findLogoutService();
    assertTrue(denyByDefault);
    assertFalse(throttlingDisabled);
    assertTrue(audit.isPresent());

    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class, () ->
        StandaloneSecurity.bootstrap()
            .mode(JCustosBootstrapMode.STRICT)
            .denyByDefault(false)
            .authentication(FakeAuthenticationService.forType(String.class))
            .authorization(new FakeAuthorizationService<String>())
            .bruteForce(new NoopLoginAttemptPolicy())
            .audit(a -> a.securityAuditService(NoopJCustosAuditService.INSTANCE))
            .logout(new SubjectClearingLogoutService<>(SubjectStores.subjectStore(), String.class))
            .threadPropagation(t -> t.inheritOnSubmit())
            .install());

    Set<String> codes = refused.warnings().stream()
        .map(JCustosBootstrapWarning::code)
        .collect(Collectors.toSet());
    assertTrue(codes.containsAll(Set.of("authorization/allow-by-omission",
        "bruteforce/noop-policy")), codes.toString());

    assertEquals(denyByDefault, JCustosServiceResolver.isDenyByDefault(),
        "deny-by-default of the first installation is in force");
    assertEquals(throttlingDisabled, JCustosServiceResolver.isLoginThrottlingDisabled(),
        "the login throttling is not switched off");
    assertSame(policy.orElse(null),
        JCustosServiceResolver.findLoginAttemptPolicy().orElse(null));
    assertSame(audit.orElseThrow(), JCustosServiceResolver.findJCustosAuditService().orElseThrow(),
        "the audit service of the first installation is in force");
    assertSame(authentication.orElseThrow(),
        JCustosServiceResolver.findAuthenticationService().orElseThrow());
    assertSame(authorization.orElseThrow(),
        JCustosServiceResolver.findAuthorizationService().orElseThrow());
    assertSame(logout.orElseThrow(), JCustosServiceResolver.findLogoutService().orElseThrow());
    assertTrue(StandaloneThreadPropagationContext.strategy().isEmpty(),
        "the thread-propagation strategy of the refused start is not left behind");
  }

  @Test
  @DisplayName("a holder published before install() is put back, not cleared")
  void refusedInstall_restoresAPreviouslyPublishedStrategy() {
    ThreadPropagationBuilder builder = new ThreadPropagationBuilder();
    builder.inheritOnSubmit();
    ThreadPropagationStrategy before = builder.toStrategy();
    StandaloneThreadPropagationContext.publish(before);

    assertThrows(JCustosBootstrapException.class, () ->
        StandaloneSecurity.bootstrap()
            .mode(JCustosBootstrapMode.STRICT)
            .authentication(FakeAuthenticationService.forType(String.class))
            .authorization(new FakeAuthorizationService<String>())
            .threadPropagation(t -> t.inheritOnSubmit())
            .install());

    assertSame(before, StandaloneThreadPropagationContext.strategy().orElseThrow());
  }
}
