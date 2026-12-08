/*-
 * #%L
 * Security Crypto — BouncyCastle
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.credential.password.bouncycastle;

import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.PublicFailureType;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.DefaultPasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.ProviderVerificationResult;
import eu.jsentinel.jcustos.credential.password.bouncycastle.argon2.Argon2idParameterNames;
import eu.jsentinel.jcustos.credential.password.bouncycastle.argon2.Argon2idParameterValidator;
import eu.jsentinel.jcustos.credential.password.bouncycastle.argon2.Argon2idPasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.dummy.DefaultDummyVerificationService;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope;
import eu.jsentinel.jcustos.credential.password.limiter.KdfBudgetReport;
import eu.jsentinel.jcustos.credential.password.limiter.KdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.limiter.KdfResourceBudget;
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.limiter.SemaphoreKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterValidator;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2PasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import eu.jsentinel.jcustos.credential.password.pepper.PepperReference;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashValidator;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashParameterValidatorRegistry;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProviderRegistry;
import eu.jsentinel.jcustos.credential.password.provider.ResourceEstimate;
import eu.jsentinel.jcustos.credential.password.rehash.RehashDecisionEngine;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB21 (CWE-400, CWE-770): the verification pipeline weighs its limiter
 * permit with the memory of the derivation that follows. With real Argon2id
 * derivations, real threads and a real {@link SemaphoreKdfExecutionLimiter},
 * the memory held by concurrent derivations stays within the budget - until
 * 00.84.30 the limiter counted calls, and sixteen concurrent 8&nbsp;MiB runs
 * all passed a 24&nbsp;MiB budget. No mocks: the metering provider and the
 * recording limiter are small real implementations that delegate.
 */
@DisplayName("SB21 - memory-weighted KDF permits in the verification pipeline")
class MemoryWeightedPipelineTest {

  private static final long MIB = 1024L * 1024L;
  private static final char[] PASSWORD = "Correct-Horse-Battery-1".toCharArray();

  /**
   * Delegates to the real Argon2id provider and meters the memory the
   * concurrent verifications hold: estimate plus a quarter, as the limiter
   * weighs it. A short pause keeps the derivations overlapping.
   */
  private static final class MeteringArgon2idProvider implements PasswordHashProvider {
    private final PasswordHashProvider delegate = new Argon2idPasswordHashProvider();
    private final AtomicLong inFlight = new AtomicLong();
    private final AtomicLong highWater = new AtomicLong();
    private final AtomicInteger runs = new AtomicInteger();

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
      long bytes = delegate.resourceEstimate(envelope.parameters()).estimatedMemoryBytes();
      long weighed = bytes + bytes / 4L;
      long now = inFlight.addAndGet(weighed);
      highWater.accumulateAndGet(now, Math::max);
      runs.incrementAndGet();
      try {
        Thread.sleep(30L);
        return delegate.verify(password, envelope, pepper);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        return delegate.verify(password, envelope, pepper);
      } finally {
        inFlight.addAndGet(-weighed);
      }
    }

    @Override public ResourceEstimate resourceEstimate(Map<String, String> parameters) {
      return delegate.resourceEstimate(parameters);
    }
  }

  /** Delegates to a real limiter and records the estimate of every acquire. */
  private static final class RecordingLimiter implements KdfExecutionLimiter {
    private final KdfExecutionLimiter delegate;
    private final List<ResourceEstimate> estimates = Collections.synchronizedList(new ArrayList<>());

    RecordingLimiter(KdfExecutionLimiter delegate) {
      this.delegate = delegate;
    }

    @Override public Optional<Lease> acquire() {
      return acquire(ResourceEstimate.UNKNOWN);
    }

    @Override public Optional<Lease> acquire(ResourceEstimate estimate) {
      estimates.add(estimate);
      return delegate.acquire(estimate);
    }
  }

  private static Map<String, String> argon2(int memoryKib) {
    Map<String, String> parameters = new LinkedHashMap<>();
    parameters.put(Argon2idParameterNames.ITERATIONS, "1");
    parameters.put(Argon2idParameterNames.MEMORY_KIB, Integer.toString(memoryKib));
    parameters.put(Argon2idParameterNames.PARALLELISM, "1");
    parameters.put(Argon2idParameterNames.HASH_LENGTH, "32");
    return parameters;
  }

  /** Argon2id preferred at {@code m = defaultKib}; PBKDF2 accepted, cheap. */
  private static PasswordHashPolicy policy(int defaultKib, int maxKib) {
    Map<String, String> min = argon2(1024);
    min.put(Argon2idParameterNames.SALT_LENGTH, "16");
    Map<String, String> max = argon2(maxKib);
    max.put(Argon2idParameterNames.ITERATIONS, "3");
    max.put(Argon2idParameterNames.SALT_LENGTH, "64");
    Map<String, String> pbkdf2 = new LinkedHashMap<>();
    pbkdf2.put(Pbkdf2ParameterNames.ITERATIONS, "1000");
    pbkdf2.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    Map<String, String> pbkdf2Min = new LinkedHashMap<>(pbkdf2);
    pbkdf2Min.put(Pbkdf2ParameterNames.SALT_LENGTH, "16");
    Map<String, String> pbkdf2Max = new LinkedHashMap<>();
    pbkdf2Max.put(Pbkdf2ParameterNames.ITERATIONS, "2000");
    pbkdf2Max.put(Pbkdf2ParameterNames.KEY_LENGTH, "64");
    pbkdf2Max.put(Pbkdf2ParameterNames.SALT_LENGTH, "64");
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Argon2idParameterNames.ALGORITHM)
        .preferredProviderId(Argon2idParameterNames.PROVIDER_ID)
        .addAcceptableAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .addAcceptableProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Argon2idParameterNames.ALGORITHM, argon2(defaultKib))
        .minimumParameters(Argon2idParameterNames.ALGORITHM, min)
        .maximumParameters(Argon2idParameterNames.ALGORITHM, max)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, pbkdf2)
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, pbkdf2Min)
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, pbkdf2Max)
        .build();
  }

  private static DefaultPasswordHashingService pipeline(
      PasswordHashProvider argon2, PasswordHashPolicy policy, KdfExecutionLimiter limiter) {
    PasswordHashProviderRegistry registry = new PasswordHashProviderRegistry(
        List.of(argon2, new Pbkdf2PasswordHashProvider()));
    return new DefaultPasswordHashingService(
        PasswordHashCodec.DEFAULT,
        new DefaultPasswordHashValidator(new PasswordHashParameterValidatorRegistry(
            List.of(new Argon2idParameterValidator(), new Pbkdf2ParameterValidator()))),
        registry,
        NoOpPepperService.INSTANCE,
        policy,
        new RehashDecisionEngine(),
        limiter,
        new DefaultDummyVerificationService(registry, policy, PasswordHashCodec.DEFAULT));
  }

  @Test
  @DisplayName("SB21: 16 concurrent 8 MiB verifications never hold more than the 24 MiB budget")
  void concurrentDerivationsStayWithinTheMemoryBudget() throws InterruptedException {
    SemaphoreKdfExecutionLimiter limiter = new SemaphoreKdfExecutionLimiter(
        new KdfResourceBudget(16, Duration.ofSeconds(2), 24L * MIB));
    MeteringArgon2idProvider argon2 = burst(limiter);
    assertTrue(argon2.runs.get() >= 2, "derivations ran: " + argon2.runs.get());
    assertTrue(argon2.highWater.get() <= 24L * MIB,
        "concurrent derivations held " + argon2.highWater.get() / MIB + " MiB, budget 24 MiB");
  }

  @Test
  @DisplayName("SB21 control: without a memory bound - the limiter before 00.84.30 - the same burst exceeds 24 MiB")
  void countOnlyLimiterExceedsTheBudget() throws InterruptedException {
    SemaphoreKdfExecutionLimiter countOnly = new SemaphoreKdfExecutionLimiter(
        new KdfResourceBudget(16, Duration.ofSeconds(2), Long.MAX_VALUE));
    MeteringArgon2idProvider argon2 = burst(countOnly);
    assertTrue(argon2.highWater.get() > 24L * MIB,
        "the meter sees overlapping derivations: " + argon2.highWater.get() / MIB + " MiB");
  }

  /**
   * Sixteen threads, half unknown users, half wrong passwords for a stored
   * hash, released together. Every outcome must be a failure - a wrong
   * guess or load shedding (JS-SEC-126) - and no thread may end with a
   * {@link Throwable}.
   */
  private static MeteringArgon2idProvider burst(KdfExecutionLimiter limiter)
      throws InterruptedException {
    MeteringArgon2idProvider argon2 = new MeteringArgon2idProvider();
    PasswordHashPolicy policy = policy(8192, 65536);
    DefaultPasswordHashingService service = pipeline(argon2, policy, limiter);
    String stored = pipeline(argon2, policy, NoLimitKdfExecutionLimiter.INSTANCE)
        .hash(PASSWORD.clone()).encodedHash();
    argon2.highWater.set(0L);
    argon2.runs.set(0);

    int threads = 16;
    CountDownLatch start = new CountDownLatch(1);
    CountDownLatch done = new CountDownLatch(threads);
    List<Object> outcomes = Collections.synchronizedList(new ArrayList<>());
    for (int i = 0; i < threads; i++) {
      boolean unknownUser = i % 2 == 0;
      Thread worker = new Thread(() -> {
        try {
          start.await();
          outcomes.add(unknownUser
              ? service.verifyAgainstNothing("attacker-guess".toCharArray())
              : service.verify("attacker-guess".toCharArray(), stored));
        } catch (Throwable t) {
          outcomes.add(t);
        } finally {
          done.countDown();
        }
      });
      worker.start();
    }
    start.countDown();
    assertTrue(done.await(60, TimeUnit.SECONDS), "all verifications finish");

    assertEquals(threads, outcomes.size());
    for (Object outcome : outcomes) {
      CredentialVerificationResult.Failed failed =
          assertInstanceOf(CredentialVerificationResult.Failed.class, outcome,
              "no thread ends with a Throwable: " + outcome);
      assertTrue(failed.publicFailureType() == PublicFailureType.INVALID_CREDENTIALS
              || failed.publicFailureType() == PublicFailureType.TEMPORARILY_UNAVAILABLE,
          "a wrong guess or load shedding (JS-SEC-126): " + failed);
    }
    return argon2;
  }

  @Test
  @DisplayName("SB21: rejected envelopes weigh the dummy estimate; a stored envelope the larger of its own and the dummy")
  void permitsAreWeighedAfterDecodingAndValidation() {
    PasswordHashPolicy policy = policy(8192, 16384);
    RecordingLimiter limiter = new RecordingLimiter(new SemaphoreKdfExecutionLimiter(
        new KdfResourceBudget(16, Duration.ofSeconds(2), 256L * MIB)));
    DefaultPasswordHashingService service = pipeline(
        new Argon2idPasswordHashProvider(), policy, limiter);
    ResourceEstimate dummy = new Argon2idPasswordHashProvider().resourceEstimate(argon2(8192));
    assertEquals(8L * MIB, dummy.estimatedMemoryBytes(), "the preferred derivation: m = 8 MiB");

    // undecodable: rejected before the permit, weighs only the dummy
    limiter.estimates.clear();
    CredentialVerificationResult.Failed garbage = assertInstanceOf(
        CredentialVerificationResult.Failed.class, service.verify(PASSWORD.clone(), "garbage"));
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_DECODE_ERROR,
        garbage.internalAuditEventType());
    assertEquals(List.of(dummy), limiter.estimates);

    // above the policy maximum (32 MiB > 16 MiB): rejected before the permit,
    // weighs the dummy - not the 32 MiB the envelope claims
    String oversized = pipeline(new Argon2idPasswordHashProvider(), policy(32768, 65536),
        NoLimitKdfExecutionLimiter.INSTANCE).hash(PASSWORD.clone()).encodedHash();
    limiter.estimates.clear();
    CredentialVerificationResult.Failed invalid = assertInstanceOf(
        CredentialVerificationResult.Failed.class, service.verify(PASSWORD.clone(), oversized));
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_INVALID_PARAMETERS,
        invalid.internalAuditEventType());
    assertEquals(List.of(dummy), limiter.estimates);

    // legacy algorithm (PBKDF2, no memory figure): max(own, dummy) = dummy,
    // because a pepper failure under the permit runs the preferred dummy derivation
    String legacy = PasswordHashingServices.defaults(
        pbkdf2Policy(), NoLimitKdfExecutionLimiter.INSTANCE).hash(PASSWORD.clone()).encodedHash();
    limiter.estimates.clear();
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        service.verify(PASSWORD.clone(), legacy));
    assertEquals(1, limiter.estimates.size());
    assertEquals(8L * MIB, limiter.estimates.getFirst().estimatedMemoryBytes());

    // preferred algorithm with a larger stored m (16 MiB, within the maximum): its own estimate
    String larger = pipeline(new Argon2idPasswordHashProvider(), policy(16384, 16384),
        NoLimitKdfExecutionLimiter.INSTANCE).hash(PASSWORD.clone()).encodedHash();
    limiter.estimates.clear();
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        service.verify(PASSWORD.clone(), larger));
    assertEquals(16L * MIB, limiter.estimates.getFirst().estimatedMemoryBytes());

    // unknown user and hash: the preferred estimate
    limiter.estimates.clear();
    service.verifyAgainstNothing(PASSWORD.clone());
    service.hash(PASSWORD.clone());
    assertEquals(List.of(dummy, dummy), limiter.estimates);
  }

  @Test
  @DisplayName("SB21: the budget report of the modern profile follows the heap")
  void modernProfileBudgetReport() {
    DefaultPasswordHashingService modern =
        (DefaultPasswordHashingService) BouncyCastleHashingServices.modern();
    KdfBudgetReport report = modern.kdfBudgetReport().orElseThrow();
    assertEquals(64L * MIB, report.preferredEstimate().estimatedMemoryBytes());
    assertEquals(80L * MIB, report.bytesPerRun());
    assertEquals(Runtime.getRuntime().maxMemory() / 2L, report.budget().maxMemoryBytes());
    long expectedRuns = Math.min(16L, report.budget().totalMemoryUnits() / 80L);
    assertEquals(Math.max(1L, expectedRuns), report.concurrentRuns());
  }

  /** The PBKDF2 parameters the test policy accepts, preferred so that it hashes PBKDF2. */
  private static PasswordHashPolicy pbkdf2Policy() {
    Map<String, String> pbkdf2 = new LinkedHashMap<>();
    pbkdf2.put(Pbkdf2ParameterNames.ITERATIONS, "1000");
    pbkdf2.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    Map<String, String> min = new LinkedHashMap<>(pbkdf2);
    min.put(Pbkdf2ParameterNames.SALT_LENGTH, "16");
    Map<String, String> max = new LinkedHashMap<>();
    max.put(Pbkdf2ParameterNames.ITERATIONS, "2000");
    max.put(Pbkdf2ParameterNames.KEY_LENGTH, "64");
    max.put(Pbkdf2ParameterNames.SALT_LENGTH, "64");
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, pbkdf2)
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, min)
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, max)
        .build();
  }
}
