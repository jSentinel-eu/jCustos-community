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

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.standalone.ThreadLocalSubjectStore;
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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL174 (CWE-665): a refused {@code STRICT} start leaves the process state as it was, a
 * corrected second start succeeds, and a conflict with the process-global holders of an earlier
 * bootstrap arrives as a {@link JCustosBootstrapException} with a finding instead of a bare
 * {@link IllegalStateException}. Real stores, real holders; no mocking framework.
 */
@DisplayName("StandaloneSecurity.bootstrap() - refused starts and holder conflicts (SL174)")
class StandaloneHolderConflictTest {

  @BeforeEach
  @AfterEach
  void resetHolders() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    StandaloneThreadPropagationContext.reset();
    StandaloneInteractiveLoginContext.reset();
  }

  @Test
  @DisplayName("a refused STRICT start leaves the process state untouched")
  void strictRefusalLeavesProcessStateUntouched() {
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class, () ->
        sharedStorePropagation(JCustosBootstrapMode.STRICT).install());

    assertTrue(codes(refused.warnings())
            .contains(StandaloneJCustosBootstrapImpl.THREAD_PROPAGATION_WITH_SHARED_STORE),
        codes(refused.warnings()).toString());
    assertTrue(JCustosServiceResolver.findAuthenticationService().isEmpty(),
        "the authentication service of the refused start is not left behind");
    assertFalse(JCustosServiceResolver.isDenyByDefault(),
        "deny-by-default of the refused start is not left behind");
    assertTrue(StandaloneThreadPropagationContext.strategy().isEmpty(),
        "the rejected inheritOnSubmit() strategy is not left behind");
    assertTrue(StandaloneInteractiveLoginContext.configuration().isEmpty());
    assertInstanceOf(ThreadLocalSubjectStore.class, SubjectStores.subjectStore(),
        "the shared store of the refused start is not left behind");
  }

  @Test
  @DisplayName("after a refused start a corrected second start succeeds")
  void correctedSecondBootstrapSucceeds() {
    assertThrows(JCustosBootstrapException.class, () ->
        sharedStorePropagation(JCustosBootstrapMode.STRICT).install());

    JCustosRuntime runtime = StandaloneSecurity.bootstrap()
        .mode(JCustosBootstrapMode.STRICT)
        .denyByDefault(true)
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .audit(a -> a.logging())
        .logout(new SubjectClearingLogoutService<>(SubjectStores.subjectStore(), String.class))
        .threadPropagation(t -> t.none())
        .install();

    assertTrue(runtime.warnings().stream().noneMatch(w -> w.severity() == Severity.ERROR),
        runtime.warnings().toString());
    assertEquals(ThreadPropagationMode.NONE,
        StandaloneThreadPropagationContext.strategy().orElseThrow().mode());
  }

  @ParameterizedTest
  @EnumSource(JCustosBootstrapMode.class)
  @DisplayName("a different strategy than the one held is a finding, not an IllegalStateException")
  void holderConflictIsReportedAsFinding(JCustosBootstrapMode mode) {
    StandaloneSecurity.bootstrap()
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .threadPropagation(t -> t.none())
        .install();
    ThreadPropagationStrategy first = StandaloneThreadPropagationContext.strategy().orElseThrow();

    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class, () ->
        StandaloneSecurity.bootstrap()
            .mode(mode)
            .authentication(FakeAuthenticationService.forType(String.class))
            .authorization(new FakeAuthorizationService<String>())
            .subjectStore(new ThreadLocalSubjectStore())
            .threadPropagation(t -> t.inheritOnSubmit())
            .install());

    JCustosBootstrapWarning conflict = refused.warnings().stream()
        .filter(w -> w.code().equals(StandaloneJCustosBootstrapImpl.THREAD_PROPAGATION_CONFLICT))
        .findFirst()
        .orElseThrow(() -> new AssertionError(codes(refused.warnings()).toString()));
    assertEquals(Severity.ERROR, conflict.severity());
    assertEquals(first, StandaloneThreadPropagationContext.strategy().orElseThrow(),
        "the strategy of the first bootstrap stays in force");
  }

  @Test
  @DisplayName("a different interactive-login configuration than the one held is a finding")
  void interactiveLoginConflictIsReportedAsFinding() {
    InteractiveLoginPrompt prompt = message -> new InteractiveLoginPrompt.Credentials(
        "alice", new char[]{'s'});
    StandaloneSecurity.bootstrap()
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .interactiveLogin(l -> l.prompt(prompt).maxAttempts(3))
        .install();
    InteractiveLoginConfiguration first =
        StandaloneInteractiveLoginContext.configuration().orElseThrow();

    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class, () ->
        StandaloneSecurity.bootstrap()
            .mode(JCustosBootstrapMode.STRICT)
            .authentication(FakeAuthenticationService.forType(String.class))
            .authorization(new FakeAuthorizationService<String>())
            .interactiveLogin(l -> l.prompt(prompt).maxAttempts(5))
            .install());

    assertTrue(codes(refused.warnings())
            .contains(StandaloneJCustosBootstrapImpl.INTERACTIVE_LOGIN_CONFLICT),
        codes(refused.warnings()).toString());
    assertEquals(first, StandaloneInteractiveLoginContext.configuration().orElseThrow());
  }

  @Test
  @DisplayName("an equal strategy is no conflict")
  void equalStrategyIsNoConflict() {
    StandaloneSecurity.bootstrap()
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .threadPropagation(t -> t.inheritOnSubmit())
        .install();
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();

    JCustosRuntime runtime = StandaloneSecurity.bootstrap()
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .threadPropagation(t -> t.inheritOnSubmit())
        .install();

    assertFalse(codes(runtime.warnings())
        .contains(StandaloneJCustosBootstrapImpl.THREAD_PROPAGATION_CONFLICT));
  }

  @Test
  @DisplayName("counter-check: DEVELOPMENT installs the shared-store combination with a WARNING")
  void developmentInstallsWithWarning() {
    JCustosRuntime runtime = sharedStorePropagation(JCustosBootstrapMode.DEVELOPMENT).install();

    JCustosBootstrapWarning shared = runtime.warnings().stream()
        .filter(w -> w.code()
            .equals(StandaloneJCustosBootstrapImpl.THREAD_PROPAGATION_WITH_SHARED_STORE))
        .findFirst()
        .orElseThrow(() -> new AssertionError(codes(runtime.warnings()).toString()));
    assertEquals(Severity.WARNING, shared.severity());
    assertEquals(ThreadPropagationMode.INHERIT_ON_SUBMIT,
        StandaloneThreadPropagationContext.strategy().orElseThrow().mode());
    assertInstanceOf(InMemorySubjectStore.class, SubjectStores.subjectStore());
  }

  private static StandaloneJCustosBootstrap sharedStorePropagation(JCustosBootstrapMode mode) {
    return StandaloneSecurity.bootstrap()
        .mode(mode)
        .subjectStore(new InMemorySubjectStore())
        .denyByDefault(true)
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .threadPropagation(t -> t.inheritOnSubmit());
  }

  private static List<String> codes(List<JCustosBootstrapWarning> warnings) {
    return warnings.stream().map(JCustosBootstrapWarning::code).toList();
  }
}
