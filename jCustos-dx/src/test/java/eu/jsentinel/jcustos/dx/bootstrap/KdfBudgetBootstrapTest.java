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

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.password.DefaultPasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.ProviderVerificationResult;
import eu.jsentinel.jcustos.credential.password.bouncycastle.BouncyCastleHashingServices;
import eu.jsentinel.jcustos.credential.password.dummy.DefaultDummyVerificationService;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope;
import eu.jsentinel.jcustos.credential.password.limiter.KdfBudgetReport;
import eu.jsentinel.jcustos.credential.password.limiter.KdfResourceBudget;
import eu.jsentinel.jcustos.credential.password.limiter.SemaphoreKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2Defaults;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterValidator;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2PasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import eu.jsentinel.jcustos.credential.password.pepper.PepperReference;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashValidator;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashParameterValidatorRegistry;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProviderRegistry;
import eu.jsentinel.jcustos.credential.password.provider.ResourceEstimate;
import eu.jsentinel.jcustos.credential.password.rehash.RehashDecisionEngine;
import eu.jsentinel.jcustos.dx.internal.AbstractJCustosBootstrap;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB21 (CWE-400, CWE-770): the bootstrap reports
 * {@code credentials/kdf-budget-exceeds-heap} when the KDF budget of the wired
 * pipeline does not fit its preferred derivation or the heap. A budget whose
 * memory bound admits fewer derivations than {@code maxConcurrent} is safe and
 * stays a WARNING, also in STRICT; a budget that admits more than half of the
 * heap is a WARNING and an ERROR in STRICT.
 */
@DisplayName("SB21 - credentials/kdf-budget-exceeds-heap")
class KdfBudgetBootstrapTest {

  private static final String CODE = "credentials/kdf-budget-exceeds-heap";
  private static final long MIB = 1024L * 1024L;

  @BeforeEach
  @AfterEach
  void resetResolver() {
    JCustosServiceResolver.resetAll();
  }

  private static PasswordHashingService modernWith(KdfResourceBudget budget) {
    return BouncyCastleHashingServices.modern(BouncyCastleHashingServices.modernPolicy(),
        new SemaphoreKdfExecutionLimiter(budget));
  }

  private static Optional<JCustosBootstrapWarning> finding(JCustosRuntime runtime) {
    return runtime.warnings().stream().filter(w -> CODE.equals(w.code())).findFirst();
  }

  @Test
  @DisplayName("SB21: a memory budget below maxConcurrent x 80 MiB is a WARNING naming the concurrent runs - also in STRICT")
  void memoryBoundBudgetIsAWarning() {
    PasswordHashingService pipeline = modernWith(
        new KdfResourceBudget(16, Duration.ofMillis(250), 256L * MIB));
    JCustosRuntime runtime = new TestBootstrap()
        .credentials(c -> c.hashing(pipeline))
        .install();
    JCustosBootstrapWarning warning = finding(runtime).orElseThrow(
        () -> new AssertionError("16 x 80 MiB do not fit 256 MiB: " + runtime.warnings()));
    assertEquals(Severity.WARNING, warning.severity());
    assertTrue(warning.message().contains("runs 3 preferred derivation(s) of about 80 MiB"),
        warning.message());
    assertTrue(warning.suggestedFix().contains("new KdfResourceBudget(3, Duration.ofMillis(250))"),
        warning.suggestedFix());
    assertTrue(warning.suggestedFix().contains("LoginAttemptLimits.maxConcurrentCredentialChecks"),
        warning.suggestedFix());

    JCustosServiceResolver.resetAll();
    JCustosRuntime strict = new TestBootstrap()
        .credentials(c -> c.hashing(pipeline))
        .audit(a -> a.logging()) // JS-SEC-080: STRICT refuses to boot without an audit trail
        .mode(JCustosBootstrapMode.STRICT)
        .install();
    assertEquals(Severity.WARNING, finding(strict).orElseThrow().severity(),
        "the limiter sheds instead of exhausting the heap - STRICT still boots");
  }

  @Test
  @DisplayName("SB21: a budget that matches maxConcurrent and the heap raises no finding")
  void matchingBudgetIsQuiet() {
    JCustosRuntime runtime = new TestBootstrap()
        .credentials(c -> c.hashing(modernWith(
            new KdfResourceBudget(2, Duration.ofMillis(250), 256L * MIB))))
        .install();
    assertTrue(finding(runtime).isEmpty(), runtime.warnings().toString());
  }

  @Test
  @DisplayName("SB21: a budget that admits more than half of the heap is a WARNING, and an ERROR that stops STRICT")
  void budgetAboveHalfTheHeapFailsStrict() {
    // a provider whose derivation takes a quarter of the heap: sixteen of them,
    // admitted by an unbounded memory budget, need four times the heap
    PasswordHashingService pipeline = heavyPipeline(
        new KdfResourceBudget(16, Duration.ofMillis(250), Long.MAX_VALUE));
    KdfBudgetReport report =
        ((DefaultPasswordHashingService) pipeline).kdfBudgetReport().orElseThrow();
    assertTrue(report.admitsMoreThanHalfHeap(), report.toString());

    JCustosRuntime lenient = new TestBootstrap()
        .credentials(c -> c.hashing(pipeline))
        .install();
    JCustosBootstrapWarning warning = finding(lenient).orElseThrow();
    assertEquals(Severity.WARNING, warning.severity());
    assertTrue(warning.message().contains("more than half of the heap"), warning.message());

    JCustosServiceResolver.resetAll();
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> new TestBootstrap()
            .credentials(c -> c.hashing(pipeline))
            .audit(a -> a.logging())
            .mode(JCustosBootstrapMode.STRICT)
            .install());
    assertTrue(refused.warnings().stream()
        .anyMatch(w -> CODE.equals(w.code()) && w.severity() == Severity.ERROR));
    assertEquals(1, refused.warnings().stream()
        .filter(w -> w.severity() == Severity.ERROR).count(),
        "the budget is the only reason STRICT refuses: " + refused.warnings());
  }

  @Test
  @DisplayName("SB21: .modern() with the default budget reports exactly when 16 x 80 MiB exceed half of the heap, and STRICT boots")
  void modernDefaultFollowsTheHeap() {
    JCustosRuntime runtime = new TestBootstrap()
        .credentials(c -> c.modern())
        .audit(a -> a.logging())
        .mode(JCustosBootstrapMode.STRICT)
        .install();
    long budgetUnits = KdfResourceBudget.defaults().totalMemoryUnits();
    boolean expected = budgetUnits / 80L < 16L;
    assertEquals(expected, finding(runtime).isPresent(),
        "heap " + Runtime.getRuntime().maxMemory() / MIB + " MiB: " + runtime.warnings());
    finding(runtime).ifPresent(w -> assertEquals(Severity.WARNING, w.severity()));
  }

  /** PBKDF2 pipeline whose provider claims a quarter of the heap per derivation. */
  private static PasswordHashingService heavyPipeline(KdfResourceBudget budget) {
    PasswordHashProvider heavy = new HeavyEstimateProvider(
        new Pbkdf2PasswordHashProvider(), Runtime.getRuntime().maxMemory() / 4L);
    PasswordHashPolicy policy = Pbkdf2Defaults.referencePolicy();
    PasswordHashProviderRegistry registry = new PasswordHashProviderRegistry(List.of(heavy));
    return new DefaultPasswordHashingService(
        PasswordHashCodec.DEFAULT,
        new DefaultPasswordHashValidator(new PasswordHashParameterValidatorRegistry(
            List.of(new Pbkdf2ParameterValidator()))),
        registry,
        NoOpPepperService.INSTANCE,
        policy,
        new RehashDecisionEngine(),
        new SemaphoreKdfExecutionLimiter(budget),
        new DefaultDummyVerificationService(registry, policy, PasswordHashCodec.DEFAULT));
  }

  /** Delegates to a real provider and reports a fixed memory estimate. */
  private record HeavyEstimateProvider(PasswordHashProvider delegate, long memoryBytes)
      implements PasswordHashProvider {
    @Override public String providerId() {
      return delegate.providerId();
    }

    @Override public String algorithm() {
      return delegate.algorithm();
    }

    @Override public PasswordHashResult hash(char[] password, PasswordHashPolicy policy,
                                             Optional<PepperReference> pepper) {
      return delegate.hash(password, policy, pepper);
    }

    @Override public ProviderVerificationResult verify(char[] password, PasswordHashEnvelope envelope,
                                                       Optional<PepperReference> pepper) {
      return delegate.verify(password, envelope, pepper);
    }

    @Override public ResourceEstimate resourceEstimate(Map<String, String> parameters) {
      return new ResourceEstimate(0L, memoryBytes);
    }
  }

  private static final class TestBootstrap
      extends AbstractJCustosBootstrap<TestBootstrap> {
    @Override
    public JCustosRuntime install() {
      List<RegisteredJCustosService> services = new ArrayList<>();
      List<JCustosBootstrapWarning> warnings = new ArrayList<>();
      applyAuditConfiguration(services, warnings);
      applyCredentialConfiguration(services, warnings);
      JCustosBootstrapMode mode = state.mode();
      if (mode == JCustosBootstrapMode.STRICT
          && warnings.stream().anyMatch(w -> w.severity() == Severity.ERROR)) {
        throw new JCustosBootstrapException(warnings);
      }
      return new JCustosRuntime(services, warnings, mode);
    }
  }
}
