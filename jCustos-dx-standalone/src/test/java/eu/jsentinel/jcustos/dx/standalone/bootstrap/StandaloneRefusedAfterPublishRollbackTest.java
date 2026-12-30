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
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * PIT V00.87.00: SL119 for a start refused by the {@code STRICT} gate after the
 * thread-propagation strategy and the interactive-login configuration were published - the
 * SB59 finding of a shared store set before {@code install()}. Each holder is cleared when it
 * was empty before, and an equal value published earlier is put back as the same instance.
 * Real bootstraps and holders; no mocks.
 */
@DisplayName("StandaloneSecurity.bootstrap() - a start refused after publishing restores the holders (SL119)")
class StandaloneRefusedAfterPublishRollbackTest {

  @BeforeEach
  @AfterEach
  void resetHolders() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    StandaloneThreadPropagationContext.reset();
    StandaloneInteractiveLoginContext.reset();
  }

  private static final InteractiveLoginPrompt PROMPT =
      message -> new InteractiveLoginPrompt.Credentials("alice", new char[] {'s'});

  private static void refusedStrictStartWithSharedStore() {
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    assertThrows(JCustosBootstrapException.class, () -> StandaloneSecurity.bootstrap()
        .mode(JCustosBootstrapMode.STRICT)
        .denyByDefault(true)
        .audit(a -> a.logging())
        .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class))
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .threadPropagation(t -> t.inheritOnSubmit())
        .interactiveLogin(l -> l.prompt(PROMPT).maxAttempts(3))
        .install());
  }

  private static InteractiveLoginConfiguration loginConfiguration() {
    InteractiveLoginBuilder builder = new InteractiveLoginBuilder();
    builder.prompt(PROMPT).maxAttempts(3);
    return builder.toConfiguration();
  }

  @Test
  @DisplayName("an empty holder is empty again after the refusal")
  void emptyHolderStaysEmpty() {
    refusedStrictStartWithSharedStore();

    assertTrue(StandaloneThreadPropagationContext.strategy().isEmpty(),
        "the strategy of the refused start must not stay published");
    assertTrue(StandaloneInteractiveLoginContext.configuration().isEmpty(),
        "the interactive-login configuration of the refused start must not stay published");
  }

  @Test
  @DisplayName("an equal strategy published before is put back as the same instance")
  void earlierStrategyIsPutBack() {
    ThreadPropagationBuilder builder = new ThreadPropagationBuilder();
    builder.inheritOnSubmit();
    ThreadPropagationStrategy before = builder.toStrategy();
    StandaloneThreadPropagationContext.publish(before);

    refusedStrictStartWithSharedStore();

    ThreadPropagationStrategy after = StandaloneThreadPropagationContext.strategy().orElseThrow(
        () -> new AssertionError("the earlier strategy must be published again"));
    assertSame(before, after);
  }

  @Test
  @DisplayName("an equal interactive-login configuration published before is put back as the same instance")
  void earlierLoginConfigurationIsPutBack() {
    InteractiveLoginConfiguration before = loginConfiguration();
    StandaloneInteractiveLoginContext.publish(before);

    refusedStrictStartWithSharedStore();

    InteractiveLoginConfiguration after = StandaloneInteractiveLoginContext.configuration()
        .orElseThrow(() -> new AssertionError("the earlier configuration must be published again"));
    assertSame(before, after);
  }
}
