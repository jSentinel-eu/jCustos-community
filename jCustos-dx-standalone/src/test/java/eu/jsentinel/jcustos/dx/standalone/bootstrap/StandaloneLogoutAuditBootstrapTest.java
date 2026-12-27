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

import eu.jsentinel.jcustos.audit.LoginSucceeded;
import eu.jsentinel.jcustos.audit.LogoutPerformed;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.logout.LogoutScope;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.standalone.StandaloneLoginFlow;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL178 (CWE-778), through the real standalone bootstrap: the {@code LogoutService} the
 * bootstrap requires ({@code logout/missing-service}) is the one {@code loginFlow.logout()}
 * reaches, as README and demos show it. Until 00.87.00 the flow bypassed it - the report named
 * the service, but no listener ran and no {@code LogoutPerformed} was written.
 */
@DisplayName("SL178 - the bootstrapped LogoutService is reached by loginFlow.logout()")
class StandaloneLogoutAuditBootstrapTest {

  private static final String CREDENTIALS = "synthetic-credentials";
  private static final String USER = "alice";

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final List<String> listenerCalls = new CopyOnWriteArrayList<>();

  @BeforeEach
  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  @Test
  @DisplayName("login and loginFlow.logout(): one LoginSucceeded, one LogoutPerformed, the listener once")
  void flowLogout_reachesTheBootstrappedService() {
    SubjectClearingLogoutService<String> logout =
        new SubjectClearingLogoutService<>(SubjectStores.subjectStore(), String.class);
    logout.addListener((subjectId, sessionId, scope) ->
        listenerCalls.add(subjectId.value() + "|" + scope));
    FakeAuthenticationService<String, String> authentication =
        FakeAuthenticationService.<String, String>forType(String.class).register(CREDENTIALS, USER);

    JCustosRuntime runtime = StandaloneSecurity.bootstrap()
        .mode(JCustosBootstrapMode.DEVELOPMENT)
        .authentication(authentication)
        .authorization(new FakeAuthorizationService<String>())
        .audit(a -> a.securityAuditService(audit))
        .logout(logout)
        .install();
    assertTrue(runtime.warnings().stream().noneMatch(w -> "logout/missing-service".equals(w.code())),
        runtime.warnings().toString());
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);

    StandaloneLoginFlow<String, String> loginFlow = new StandaloneLoginFlow<>();
    assertInstanceOf(StandaloneLoginFlow.LoginResult.Success.class,
        loginFlow.login(CREDENTIALS, USER));
    loginFlow.logout();

    assertEquals(1, audit.all(LoginSucceeded.class).size(), audit.events().toString());
    LogoutPerformed performed = audit.single(LogoutPerformed.class);
    assertEquals(USER, performed.subjectId());
    assertEquals(LogoutScope.CurrentSession, performed.scope());
    assertEquals(List.of(USER + "|" + LogoutScope.CurrentSession), listenerCalls);
    assertTrue(SubjectStores.subjectStore().currentSubject(String.class).isEmpty());
  }
}
