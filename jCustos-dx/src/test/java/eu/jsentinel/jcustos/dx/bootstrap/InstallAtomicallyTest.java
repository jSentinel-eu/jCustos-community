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
package eu.jsentinel.jcustos.dx.bootstrap;

import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.dx.diagnostics.OAuth2DiagnosticState;
import eu.jsentinel.jcustos.dx.diagnostics.OidcDiagnosticState;
import eu.jsentinel.jcustos.dx.internal.AbstractJCustosBootstrap;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER46 (CWE-665): {@code AbstractJCustosBootstrap.installAtomically} puts back what a refused
 * install body published process-wide - the default {@code JCustosContext}, the diagnostic
 * holders of the base and the adapter's own holders - and leaves a successful install alone.
 * Real bootstrap passes and real holders, no mocks.
 */
@DisplayName("AbstractJCustosBootstrap.installAtomically - a refused install restores the shared state (ER46)")
class InstallAtomicallyTest {

  private static final OAuth2DiagnosticState.Snapshot OAUTH2_BEFORE =
      new OAuth2DiagnosticState.Snapshot(false, true, false, false);
  private static final OidcDiagnosticState.Snapshot OIDC_REFUSED =
      new OidcDiagnosticState.Snapshot(false, false, false, false);

  /** Test bootstrap whose install body is the test's, run through installAtomically. */
  static final class TestBootstrap extends AbstractJCustosBootstrap<TestBootstrap> {
    private final Consumer<TestBootstrap> body;
    final AtomicInteger adapterRestores = new AtomicInteger();
    RuntimeException adapterRestoreFailure;

    TestBootstrap(Consumer<TestBootstrap> body) {
      this.body = body;
    }

    @Override
    public JCustosRuntime install() {
      return installAtomically(() -> {
        body.accept(this);
        return new JCustosRuntime(List.of(), List.of(), state.mode());
      });
    }

    @Override
    protected Runnable captureAdapterState() {
      return () -> {
        adapterRestores.incrementAndGet();
        if (adapterRestoreFailure != null) {
          throw adapterRestoreFailure;
        }
      };
    }

    /** The shared configuration pass of the base, as every adapter runs it. */
    List<JCustosBootstrapWarning> applyCommon() {
      List<RegisteredJCustosService> services = new ArrayList<>();
      List<JCustosBootstrapWarning> warnings = new ArrayList<>();
      applyAuthenticationAndAuthorization("TestBootstrap", services, warnings);
      applyCommonConfiguration(AdapterKind.STANDALONE, services, warnings);
      return warnings;
    }
  }

  @BeforeEach
  @AfterEach
  void resetHolders() {
    JCustosServiceResolver.resetAll();
    OAuth2DiagnosticState.reset();
    OidcDiagnosticState.reset();
  }

  @Test
  @DisplayName("a STRICT refusal after the shared configuration pass restores the default context and the diagnostic holders")
  void refusedInstall_restoresSharedState() {
    AuthenticationService<String, String> before = FakeAuthenticationService.forType(String.class);
    JCustosServiceResolver.setAuthenticationService(before);
    OAuth2DiagnosticState.publish(OAUTH2_BEFORE);

    TestBootstrap bootstrap = new TestBootstrap(b -> {
      b.applyCommon();
      OAuth2DiagnosticState.publish(new OAuth2DiagnosticState.Snapshot(true, false, true, true));
      OidcDiagnosticState.publish(OIDC_REFUSED);
      assertTrue(JCustosServiceResolver.isDenyByDefault(), "the body did publish");
      throw new JCustosBootstrapException(List.of(new JCustosBootstrapWarning(
          Severity.ERROR, "test/refused", "refused by the test", "none")));
    });
    bootstrap.mode(JCustosBootstrapMode.STRICT)
        .authentication(FakeAuthenticationService.forType(String.class))
        .denyByDefault(true)
        .audit(a -> a.logging());

    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        bootstrap::install);

    assertEquals("test/refused", refused.warnings().getFirst().code(),
        "the body's exception reaches the caller unchanged");
    assertSame(before, JCustosServiceResolver.findAuthenticationService().orElseThrow());
    assertFalse(JCustosServiceResolver.isDenyByDefault());
    assertSame(OAUTH2_BEFORE, OAuth2DiagnosticState.current().orElseThrow());
    assertTrue(OidcDiagnosticState.current().isEmpty());
    assertEquals(1, bootstrap.adapterRestores.get(), "the adapter's holders are restored once");
  }

  @Test
  @DisplayName("any RuntimeException of the body triggers the rollback, not only JCustosBootstrapException")
  void otherRuntimeException_alsoRollsBack() {
    IllegalStateException failure = new IllegalStateException("holder conflict");
    TestBootstrap bootstrap = new TestBootstrap(b -> {
      b.applyCommon();
      throw failure;
    });
    bootstrap.denyByDefault(true);

    IllegalStateException thrown = assertThrows(IllegalStateException.class, bootstrap::install);

    assertSame(failure, thrown);
    assertFalse(JCustosServiceResolver.isDenyByDefault());
    assertEquals(1, bootstrap.adapterRestores.get());
  }

  @Test
  @DisplayName("a successful install keeps what it published and does not run the restore")
  void successfulInstall_keepsItsState() {
    TestBootstrap bootstrap = new TestBootstrap(TestBootstrap::applyCommon);
    bootstrap.denyByDefault(true);

    bootstrap.install();

    assertTrue(JCustosServiceResolver.isDenyByDefault());
    assertEquals(0, bootstrap.adapterRestores.get());
  }

  @Test
  @DisplayName("a failing restore is attached as suppressed and the other holders are restored all the same")
  void failingRestore_isSuppressedAndTheRestContinues() {
    IllegalStateException failure = new IllegalStateException("refused");
    IllegalStateException restoreFailure = new IllegalStateException("adapter restore failed");
    TestBootstrap bootstrap = new TestBootstrap(b -> {
      b.applyCommon();
      OidcDiagnosticState.publish(OIDC_REFUSED);
      throw failure;
    });
    bootstrap.adapterRestoreFailure = restoreFailure;
    bootstrap.denyByDefault(true);

    IllegalStateException thrown = assertThrows(IllegalStateException.class, bootstrap::install);

    assertSame(failure, thrown);
    assertArrayEquals(new Throwable[] {restoreFailure}, thrown.getSuppressed());
    assertFalse(JCustosServiceResolver.isDenyByDefault(), "the default context is restored");
    assertTrue(OidcDiagnosticState.current().isEmpty(), "the diagnostic holder is restored");
  }
}
